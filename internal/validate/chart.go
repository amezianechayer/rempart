package validate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Chart archives of a bundle (obligation (is), T175): the gate reads each
// one, bounded, before any tool; a chart is admitted only when every entry is
// a directory or a regular file of the closed list, under one chart
// directory, and no file carries an exception annotation of a scanner.

// Bounds of a chart archive, on the bytes really decompressed.
const (
	maxChartBytes   = 8 << 20
	maxChartEntries = 512
)

// chartFileRe is the closed list of the files of a chart, relative to its
// directory: no nested chart, no script, no binary.
var chartFileRe = regexp.MustCompile(`^(Chart\.yaml|values\.yaml|values\.schema\.json|\.helmignore|README\.md|LICENSE|templates/([a-z0-9][a-z0-9_.-]*/)*[a-zA-Z0-9_][a-zA-Z0-9_.-]*\.(yaml|yml|tpl|txt))$`)

// boundedReader fails once more than n bytes are read.
type boundedReader struct {
	r io.Reader
	n int64
}

var errChartBound = errors.New("chart over its bound")

func (b *boundedReader) Read(p []byte) (int, error) {
	k, err := b.r.Read(p)
	if b.n -= int64(k); b.n < 0 {
		return k, errChartBound
	}
	return k, err
}

// checkChart judges the chart archive e.
func (g *gate) checkChart(e entry) {
	bad := func(msg string) { g.add(CodeStaticFile, e.path, 0, "", msg) }
	src := bytes.NewReader(e.data) // a ByteReader: gzip reads it without buffering ahead
	zr, err := gzip.NewReader(src)
	if err != nil {
		bad("chart archive not gzip")
		return
	}
	zr.Multistream(false)
	br := &boundedReader{r: zr, n: maxChartBytes}
	tr := tar.NewReader(br)
	seen := map[string]bool{}
	chartDir := ""
	entries := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			bad("chart archive unreadable or over its bound")
			return
		}
		if entries++; entries > maxChartEntries {
			bad("chart archive with too many entries")
			return
		}
		name := strings.TrimSuffix(h.Name, "/")
		top, rel, _ := strings.Cut(name, "/")
		switch {
		case !utf8.ValidString(h.Name) || name == "" || strings.HasPrefix(h.Name, "/") || path.Clean(name) != name || strings.ContainsAny(name, "\\\x00") || top == ".." || top == ".":
			bad("chart entry with a path out of the chart")
			return
		case chartDir != "" && top != chartDir:
			bad("chart archive with more than one chart")
			return
		case seen[name]:
			bad("chart entry repeated")
			return
		}
		chartDir, seen[name] = top, true
		switch h.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		default:
			bad("chart entry neither a file nor a directory")
			return
		}
		if !chartFileRe.MatchString(rel) {
			bad("chart file outside the closed list")
			return
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			bad("chart archive unreadable or over its bound")
			return
		}
		if !utf8.Valid(data) {
			bad("chart file not in UTF-8")
			return
		}
		lower := strings.ToLower(string(data))
		for _, a := range annotations {
			if strings.Contains(lower, a) {
				g.add(CodeForbiddenException, e.path, 0, "", "exception annotation of a scanner in a chart")
				break
			}
		}
	}
	// Nothing after the archive: a second gzip member or trailing bytes.
	if _, err := io.Copy(io.Discard, br); err != nil {
		bad("chart archive over its bound")
		return
	}
	if src.Len() > 0 {
		bad("data after the chart archive")
		return
	}
	if chartDir == "" || !seen[chartDir+"/Chart.yaml"] {
		bad("chart archive without Chart.yaml")
	}
}
