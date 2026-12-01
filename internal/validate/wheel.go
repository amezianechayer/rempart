package validate

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Extraction of a wheel of the lock (ADR 0016 D5, T180). Every member is
// checked against RECORD while it is written; nothing of a refused wheel is
// kept by LoadToolchain.

// Bounds of the extraction (D5, step 8).
const (
	maxWheelFileBytes = 128 << 20
	maxTotalBytes     = 512 << 20
	maxTotalFiles     = 50_000
	maxRatio          = 100
	ratioFloor        = 1 << 10 // a compressed size under 1 KiB counts as 1 KiB
	maxMetaBytes      = 16 << 20
)

var wheelVersionRe = regexp.MustCompile(`(?m)^Wheel-Version: 1\.[0-9]+\r?$`)

// budget is what the extraction of all the wheels of a load may still use.
type budget struct {
	files int
	bytes int64
}

func newBudget() *budget { return &budget{files: maxTotalFiles, bytes: maxTotalBytes} }

func wheelErr(reason string) error { return toolchainErr("wheel: " + reason) }

// memberNameOK reports whether name is a relative UTF-8 path without an
// empty, . or .. segment, backslash or NUL (D5, step 2).
func memberNameOK(name string) bool {
	if name == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, "/") {
		return false
	}
	for seg := range strings.SplitSeq(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// refusedFile reports whether the destination dest of a member is a kind D5
// refuses (step 5): bytecode, a .pth file, a customize module at the root,
// a signature of RECORD.
func refusedFile(dest string) bool {
	base := path.Base(dest)
	switch {
	case strings.HasSuffix(base, ".pyc"), strings.HasSuffix(base, ".pth"),
		base == "RECORD.jws", base == "RECORD.p7s",
		dest == "sitecustomize.py", dest == "usercustomize.py":
		return true
	}
	return strings.Contains("/"+dest+"/", "/__pycache__/")
}

type recordEntry struct {
	sum  []byte
	size int64
}

// readMember reads a small member whole, bounded.
func readMember(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, wheelErr("member unreadable")
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxMetaBytes+1))
	if err != nil || len(b) > maxMetaBytes {
		return nil, wheelErr("metadata unreadable or too large")
	}
	return b, nil
}

// parseRecord reads RECORD (step 6): sha256 only, a size, every line a
// member of the wheel.
func parseRecord(body []byte, record string, files map[string]*zip.File) (map[string]*recordEntry, error) {
	r := csv.NewReader(bytes.NewReader(body))
	r.FieldsPerRecord = 3
	rows, err := r.ReadAll()
	if err != nil {
		return nil, wheelErr("RECORD malformed")
	}
	entries := map[string]*recordEntry{}
	for _, row := range rows {
		name, hash, size := row[0], row[1], row[2]
		if files[name] == nil || entries[name] != nil {
			return nil, wheelErr("RECORD names a missing or repeated member")
		}
		if name == record {
			if hash != "" || size != "" {
				return nil, wheelErr("RECORD line of RECORD")
			}
			entries[name] = &recordEntry{}
			continue
		}
		enc, ok := strings.CutPrefix(hash, "sha256=")
		sum, err := base64.RawURLEncoding.DecodeString(enc)
		n, serr := strconv.ParseInt(size, 10, 64)
		if !ok || err != nil || len(sum) != sha256.Size || serr != nil || n < 0 || strconv.FormatInt(n, 10) != size {
			return nil, wheelErr("RECORD hash or size")
		}
		entries[name] = &recordEntry{sum: sum, size: n}
	}
	return entries, nil
}

// installWheel extracts the checked private copy of a wheel into site (D5).
func installWheel(wheel string, w lockWheel, site *os.Root, b *budget) error {
	zr, err := zip.OpenReader(wheel)
	if err != nil {
		return wheelErr("not a zip")
	}
	defer func() { _ = zr.Close() }()
	stem := strings.ReplaceAll(w.Name, "-", "_") + "-" + w.Version
	distInfo, data := stem+".dist-info", stem+".data"
	files := map[string]*zip.File{}
	seen := map[string]bool{}
	var order []string
	for _, f := range zr.File {
		mode := f.Mode()
		isDir := mode.IsDir() || strings.HasSuffix(f.Name, "/")
		name := f.Name
		if isDir {
			name = strings.TrimSuffix(name, "/")
		}
		if !memberNameOK(name) || seen[name] {
			return wheelErr("member name")
		}
		seen[name] = true
		if mode.Type()&^fs.ModeDir != 0 || (isDir && !mode.IsDir() && mode.Type() != 0) {
			return wheelErr("member kind")
		}
		top, _, _ := strings.Cut(name, "/")
		if (strings.HasSuffix(top, ".dist-info") && top != distInfo) || (strings.HasSuffix(top, ".data") && top != data) {
			return wheelErr("dist-info or data directory of another distribution")
		}
		if !isDir {
			files[name] = f
			order = append(order, name)
		}
	}
	record := distInfo + "/RECORD"
	if files[distInfo+"/WHEEL"] == nil || files[record] == nil {
		return wheelErr("WHEEL or RECORD missing")
	}
	wheelMeta, err := readMember(files[distInfo+"/WHEEL"])
	if err != nil {
		return err
	}
	if !wheelVersionRe.Match(wheelMeta) {
		return wheelErr("Wheel-Version")
	}
	recordBody, err := readMember(files[record])
	if err != nil {
		return err
	}
	entries, err := parseRecord(recordBody, record, files)
	if err != nil {
		return err
	}
	for _, name := range order {
		if entries[name] == nil {
			return wheelErr("member outside RECORD")
		}
	}
	for _, name := range order {
		dest, extract := name, true
		if rest, ok := strings.CutPrefix(name, data+"/"); ok {
			scheme, sub, found := strings.Cut(rest, "/")
			switch {
			case !found:
				return wheelErr("data member")
			case scheme == "purelib" || scheme == "platlib":
				dest = sub
			case scheme == "scripts" || scheme == "data":
				extract = false // checked against RECORD, never extracted (task 0)
			default:
				return wheelErr("data scheme")
			}
		}
		if refusedFile(name) || refusedFile(dest) {
			return wheelErr("refused file kind")
		}
		if err := copyMember(files[name], entries[name], dest, extract, site, b); err != nil {
			return err
		}
	}
	return nil
}

// copyMember streams one member through its RECORD check, into site at dest
// when extract (O_EXCL, 0400), bounded by D5 step 8.
func copyMember(f *zip.File, e *recordEntry, dest string, extract bool, site *os.Root, b *budget) error {
	limit := int64(maxWheelFileBytes)
	if comp := max(int64(f.CompressedSize64), ratioFloor); comp <= limit/maxRatio { //nolint:gosec // G115: a size of the zip, bounded just after.
		limit = comp * maxRatio
	}
	rc, err := f.Open()
	if err != nil {
		return wheelErr("member unreadable")
	}
	defer func() { _ = rc.Close() }()
	out := io.Discard
	if extract {
		b.files--
		if b.files < 0 {
			return wheelErr("too many files")
		}
		if dir := path.Dir(dest); dir != "." {
			if err := site.MkdirAll(dir, 0o700); err != nil {
				return wheelErr("directory")
			}
		}
		file, err := site.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
		if err != nil {
			return wheelErr("file collision or unwritable")
		}
		defer func() { _ = file.Close() }()
		out = file
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(rc, limit+1))
	if err != nil {
		return wheelErr("member copy")
	}
	if n > limit {
		return wheelErr("member too large or too compressed")
	}
	if extract {
		b.bytes -= n
		if b.bytes < 0 {
			return wheelErr("too many bytes")
		}
	}
	// RECORD alone has no line of its own to match (its sum is nil).
	if e.sum != nil && (n != e.size || !bytes.Equal(h.Sum(nil), e.sum)) {
		return wheelErr("member does not match RECORD")
	}
	return nil
}

// sealTree gives every directory under dir the mode 0500 (D5, step 9), once
// all the wheels are extracted; links are never followed.
func sealTree(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0o500) //nolint:gosec // G302: a directory of the private copy, read and searched by its owner.
		}
		return nil
	})
}
