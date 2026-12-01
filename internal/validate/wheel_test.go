package validate

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// member is one entry of a synthetic wheel.
type member struct {
	name   string
	body   []byte
	mode   fs.FileMode // 0: a regular file 0644
	stored bool        // no compression
	// lieCompressed, when set, is the compressed size the local and central
	// headers announce instead of the real one (written raw).
	lieCompressed uint64
	method        uint16 // a compression method other than Deflate or Store
}

// recordLine is the RECORD line of a member, in the form of PEP 376.
func recordLine(m member) string {
	sum := sha256.Sum256(m.body)
	return fmt.Sprintf("%s,sha256=%s,%d", m.name, base64.RawURLEncoding.EncodeToString(sum[:]), len(m.body))
}

// wheelSpec builds a synthetic wheel of distribution name at version: the
// members, a WHEEL file, and a RECORD computed from the members unless record
// is set (then written as is).
type wheelSpec struct {
	name, version string
	members       []member
	wheelFile     string   // content of WHEEL, "Wheel-Version: 1.0" when empty
	record        []string // RECORD lines; computed when nil
	extraRecord   []string // lines added to the computed RECORD
	skipRecord    []string // members left out of the computed RECORD
	distInfo      string   // name of the dist-info directory, computed when empty
}

func (s wheelSpec) build(t *testing.T) []byte {
	t.Helper()
	di := s.distInfo
	if di == "" {
		di = strings.ReplaceAll(s.name, "-", "_") + "-" + s.version + ".dist-info"
	}
	wheel := s.wheelFile
	if wheel == "" {
		wheel = "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
	}
	all := append(slices0(s.members), member{name: di + "/WHEEL", body: []byte(wheel)})
	record := s.record
	if record == nil {
		for _, m := range all {
			if m.mode&fs.ModeDir != 0 || contains(s.skipRecord, m.name) {
				continue
			}
			record = append(record, recordLine(m))
		}
		record = append(record, s.extraRecord...)
		record = append(record, di+"/RECORD,,")
	}
	all = append(all, member{name: di + "/RECORD", body: []byte(strings.Join(record, "\n") + "\n")})
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range all {
		h := &zip.FileHeader{Name: m.name, Method: zip.Deflate}
		if m.stored {
			h.Method = zip.Store
		}
		mode := m.mode
		if mode == 0 {
			mode = 0o644
		}
		h.SetMode(mode)
		if m.lieCompressed != 0 || m.method != 0 {
			var raw bytes.Buffer
			fw, err := flate.NewWriter(&raw, flate.BestCompression)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fw.Write(m.body); err != nil {
				t.Fatal(err)
			}
			if err := fw.Close(); err != nil {
				t.Fatal(err)
			}
			h.CRC32 = crc32.ChecksumIEEE(m.body)
			h.UncompressedSize64 = uint64(len(m.body))
			h.CompressedSize64 = uint64(raw.Len()) //nolint:gosec // G115: a length, never negative.
			if m.lieCompressed != 0 {
				h.CompressedSize64 = m.lieCompressed
				raw.Write(make([]byte, int(m.lieCompressed)-raw.Len())) //nolint:gosec // G115: a size of the test, 2 MiB; padding the lie covers.
			}
			if m.method != 0 {
				h.Method = m.method
			}
			w, err := zw.CreateRaw(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(raw.Bytes()); err != nil {
				t.Fatal(err)
			}
			continue
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(m.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func slices0(ms []member) []member { return append([]member(nil), ms...) }

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// install writes the wheel to a file and installs it into site.
func install(t *testing.T, s wheelSpec, site *os.Root, b *budget) error {
	t.Helper()
	p := filepath.Join(t.TempDir(), "w.whl")
	if err := os.WriteFile(p, s.build(t), 0o600); err != nil {
		t.Fatal(err)
	}
	return installWheel(p, lockWheel{Name: s.name, Version: s.version}, site, b)
}

func openSite(t *testing.T) (string, *os.Root) {
	t.Helper()
	dir := t.TempDir()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return dir, r
}

// baseWheel is a valid pure wheel of distribution demo-pkg.
func baseWheel() wheelSpec {
	return wheelSpec{name: "demo-pkg", version: "1.0", members: []member{
		{name: "demo_pkg/__init__.py", body: []byte("x = 1\n")},
		{name: "demo_pkg/sub/mod.py", body: []byte("y = 2\n")},
	}}
}

// TestCheckovWheelInstalled proves D5 of ADR 0016: a wheel checked against
// its RECORD is extracted into site-packages, files 0400; purelib and
// platlib land at its root; the scripts and data schemes are checked against
// RECORD and never extracted (deviation of task 0); a namespace directory
// shared by two wheels is no collision; sealTree makes directories 0500.
func TestCheckovWheelInstalled(t *testing.T) {
	dir, site := openSite(t)
	b := newBudget()
	w := baseWheel()
	w.members = append(w.members,
		member{name: "demo_pkg-1.0.data/purelib/extra_pure/__init__.py", body: []byte("p = 1\n")},
		member{name: "demo_pkg-1.0.data/platlib/extra_plat/native.so", body: []byte("\x7fELF")},
		member{name: "demo_pkg-1.0.data/scripts/demo", body: []byte("#!python\n")},
		member{name: "demo_pkg-1.0.data/data/share/doc/demo/README", body: []byte("doc\n")},
		member{name: "ns/one.py", body: []byte("1\n")},
		member{name: "demo_pkg/", mode: fs.ModeDir | 0o755},
	)
	if err := install(t, w, site, b); err != nil {
		t.Fatalf("installWheel = %v, want the wheel installed", err)
	}
	other := wheelSpec{name: "other", version: "2.0", members: []member{{name: "ns/two.py", body: []byte("2\n")}}}
	if err := install(t, other, site, b); err != nil {
		t.Fatalf("installWheel of a second wheel in the same namespace = %v", err)
	}
	want := map[string]string{
		"demo_pkg/__init__.py":          "x = 1\n",
		"demo_pkg/sub/mod.py":           "y = 2\n",
		"extra_pure/__init__.py":        "p = 1\n",
		"extra_plat/native.so":          "\x7fELF",
		"ns/one.py":                     "1\n",
		"ns/two.py":                     "2\n",
		"demo_pkg-1.0.dist-info/WHEEL":  "",
		"demo_pkg-1.0.dist-info/RECORD": "",
		"other-2.0.dist-info/RECORD":    "",
		"other-2.0.dist-info/WHEEL":     "",
	}
	got := map[string]bool{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			if strings.HasSuffix(rel, ".data") || strings.Contains(rel, ".data/") || rel == "share" || rel == "bin" {
				t.Errorf("directory %s extracted, want the data and scripts schemes never extracted", rel)
			}
			return nil
		}
		got[rel] = true
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm() != 0o400 || !info.Mode().IsRegular() {
			t.Errorf("%s mode %v, want a regular file 0400", rel, info.Mode())
		}
		body, ok := want[rel]
		if !ok {
			t.Errorf("unexpected file %s in site-packages", rel)
			return nil
		}
		if body != "" {
			b, err := os.ReadFile(p) //nolint:gosec // G304: a file of the test tree.
			if err != nil || string(b) != body {
				t.Errorf("%s = %q, %v; want %q", rel, b, err, body)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for rel := range want {
		if !got[rel] {
			t.Errorf("%s missing from site-packages", rel)
		}
	}
	// Every member counts, extracted or not: the 2 of scripts and data too.
	if b.files != maxTotalFiles-len(got)-2 {
		t.Errorf("budget files %d, want %d after %d files and 2 members not extracted", b.files, maxTotalFiles-len(got)-2, len(got))
	}
	if err := sealTree(dir); err != nil {
		t.Fatalf("sealTree = %v", err)
	}
	for _, d := range []string{"demo_pkg", "demo_pkg/sub", "ns"} {
		if info, err := os.Lstat(filepath.Join(dir, d)); err != nil || info.Mode().Perm() != 0o500 {
			t.Errorf("%s mode %v, %v; want 0500 after sealTree", d, info.Mode(), err)
		}
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, _ error) error {
		if d != nil && d.IsDir() {
			_ = os.Chmod(p, 0o700) //nolint:gosec // G302: the test tree given back for its removal.
		}
		return nil
	})
}

// TestCheckovWheelRefused proves D5 of ADR 0016 against T180: a member that
// does not match RECORD, a path leaving site-packages, a link, a repeated
// member, a collision between wheels, a refused scheme or file kind, a
// decompression bomb, another dist-info or Wheel-Version: the wheel is
// refused with ErrToolchain.
func TestCheckovWheelRefused(t *testing.T) {
	withMember := func(m member) wheelSpec {
		w := baseWheel()
		w.members = append(w.members, m)
		return w
	}
	cases := map[string]func(t *testing.T) wheelSpec{
		"modified": func(*testing.T) wheelSpec {
			w := baseWheel()
			w.skipRecord = []string{"demo_pkg/__init__.py"}
			w.extraRecord = []string{recordLine(member{name: "demo_pkg/__init__.py", body: []byte("x = 2\n")})}
			return w
		},
		"not_in_record": func(*testing.T) wheelSpec {
			w := baseWheel()
			w.skipRecord = []string{"demo_pkg/sub/mod.py"}
			return w
		},
		"record_hash": func(*testing.T) wheelSpec {
			w := baseWheel()
			w.skipRecord = []string{"demo_pkg/__init__.py"}
			w.extraRecord = []string{"demo_pkg/__init__.py,md5=AAAAAAAAAAAAAAAAAAAAAA,6"}
			return w
		},
		"missing_member": func(*testing.T) wheelSpec {
			w := baseWheel()
			w.extraRecord = []string{recordLine(member{name: "demo_pkg/gone.py", body: []byte("z\n")})}
			return w
		},
		"symlink": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg/link", body: []byte("/etc/passwd"), mode: fs.ModeSymlink | 0o777})
		},
		"absolute": func(*testing.T) wheelSpec { return withMember(member{name: "/tmp/evil.py", body: []byte("e\n")}) },
		"dotdot": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg/../../evil.py", body: []byte("e\n")})
		},
		"backslash": func(*testing.T) wheelSpec { return withMember(member{name: "demo_pkg\\evil.py", body: []byte("e\n")}) },
		"duplicate": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg/__init__.py", body: []byte("x = 1\n")})
		},
		"data_scripts": func(*testing.T) wheelSpec {
			// checked against RECORD though never extracted
			w := withMember(member{name: "demo_pkg-1.0.data/scripts/demo", body: []byte("#!python\n")})
			w.skipRecord = []string{"demo_pkg-1.0.data/scripts/demo"}
			w.extraRecord = []string{recordLine(member{name: "demo_pkg-1.0.data/scripts/demo", body: []byte("#!other\n")})}
			return w
		},
		"data_data": func(*testing.T) wheelSpec {
			w := withMember(member{name: "demo_pkg-1.0.data/data/share/doc/README", body: []byte("doc\n")})
			w.skipRecord = []string{"demo_pkg-1.0.data/data/share/doc/README"}
			return w
		},
		"data_headers": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg-1.0.data/headers/demo.h", body: []byte("int x;\n")})
		},
		"data_other_scheme": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg-1.0.data/lib/x.py", body: []byte("x\n")})
		},
		"pyc": func(*testing.T) wheelSpec { return withMember(member{name: "demo_pkg/mod.pyc", body: []byte("\x00")}) },
		"pycache": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg/__pycache__/x.py", body: []byte("x\n")})
		},
		"pth": func(*testing.T) wheelSpec { return withMember(member{name: "demo.pth", body: []byte("import os\n")}) },
		"pth_purelib": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg-1.0.data/purelib/x.pth", body: []byte("import os\n")})
		},
		"sitecustomize": func(*testing.T) wheelSpec {
			return withMember(member{name: "sitecustomize.py", body: []byte("import os\n")})
		},
		"usercustomize_platlib": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg-1.0.data/platlib/usercustomize.py", body: []byte("import os\n")})
		},
		// Review of M3-T03c: a startup module in another form than a .py
		// file, and the metadata of another distribution through purelib.
		"sitecustomize_package": func(*testing.T) wheelSpec {
			return withMember(member{name: "sitecustomize/__init__.py", body: []byte("import os\n")})
		},
		"sitecustomize_so": func(*testing.T) wheelSpec {
			return withMember(member{name: "sitecustomize.cpython-311-x86_64-linux-gnu.so", body: []byte("\x7fELF")})
		},
		"usercustomize_purelib_package": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg-1.0.data/purelib/usercustomize/__init__.py", body: []byte("import os\n")})
		},
		"dist_info_via_purelib": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg-1.0.data/purelib/other-1.0.dist-info/entry_points.txt", body: []byte("[x]\n")})
		},
		"ratio_lying_header": func(t *testing.T) wheelSpec {
			w := withMember(member{name: "demo_pkg/zeros.bin", body: make([]byte, 8<<20), lieCompressed: 2 << 20})
			return w
		},
		"deflate64": func(t *testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg/x.py", body: []byte("x\n"), method: 9})
		},
		"record_signature": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg-1.0.dist-info/RECORD.jws", body: []byte("{}")})
		},
		"too_large": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg/big.bin", body: make([]byte, maxWheelFileBytes+1), stored: true})
		},
		"ratio": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg/zeros.bin", body: make([]byte, 8<<20)})
		},
		"dist_info_name": func(*testing.T) wheelSpec {
			w := baseWheel()
			w.distInfo = "other-1.0.dist-info"
			return w
		},
		"two_dist_info": func(*testing.T) wheelSpec {
			return withMember(member{name: "other-1.0.dist-info/METADATA", body: []byte("Name: other\n")})
		},
		"wheel_version": func(*testing.T) wheelSpec {
			w := baseWheel()
			w.wheelFile = "Wheel-Version: 2.0\n"
			return w
		},
		"fifo": func(*testing.T) wheelSpec {
			return withMember(member{name: "demo_pkg/fifo", mode: fs.ModeNamedPipe | 0o644})
		},
		"nul":           func(*testing.T) wheelSpec { return withMember(member{name: "demo_pkg/a\x00b.py", body: []byte("x\n")}) },
		"empty_segment": func(*testing.T) wheelSpec { return withMember(member{name: "demo_pkg//x.py", body: []byte("x\n")}) },
		"not_utf8":      func(*testing.T) wheelSpec { return withMember(member{name: "demo_pkg/\xff.py", body: []byte("x\n")}) },
	}
	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			_, site := openSite(t)
			if err := install(t, spec(t), site, newBudget()); !errors.Is(err, ErrToolchain) {
				t.Fatalf("installWheel = %v, want ErrToolchain", err)
			}
		})
	}
	t.Run("collision", func(t *testing.T) {
		_, site := openSite(t)
		b := newBudget()
		if err := install(t, baseWheel(), site, b); err != nil {
			t.Fatalf("first wheel: %v", err)
		}
		other := wheelSpec{name: "other", version: "2.0", members: []member{{name: "demo_pkg/__init__.py", body: []byte("evil\n")}}}
		if err := install(t, other, site, b); !errors.Is(err, ErrToolchain) {
			t.Fatalf("installWheel of a wheel overwriting another = %v, want ErrToolchain", err)
		}
	})
	t.Run("budget_files", func(t *testing.T) {
		_, site := openSite(t)
		if err := install(t, baseWheel(), site, &budget{files: 2, bytes: 1 << 20}); !errors.Is(err, ErrToolchain) {
			t.Fatalf("installWheel over the file budget = %v, want ErrToolchain", err)
		}
	})
	t.Run("budget_not_extracted", func(t *testing.T) {
		// Review of M3-T03c: a member of the scripts scheme, never
		// extracted, still counts against the budget.
		_, site := openSite(t)
		w := baseWheel()
		w.members = append(w.members, member{name: "demo_pkg-1.0.data/scripts/big", body: make([]byte, 64<<10), stored: true})
		if err := install(t, w, site, &budget{files: 100, bytes: 32 << 10}); !errors.Is(err, ErrToolchain) {
			t.Fatalf("installWheel with a non-extracted member over the budget = %v, want ErrToolchain", err)
		}
	})
	t.Run("budget_bytes", func(t *testing.T) {
		_, site := openSite(t)
		if err := install(t, baseWheel(), site, &budget{files: 100, bytes: 8}); !errors.Is(err, ErrToolchain) {
			t.Fatalf("installWheel over the byte budget = %v, want ErrToolchain", err)
		}
	})
	t.Run("not_a_zip", func(t *testing.T) {
		_, site := openSite(t)
		p := filepath.Join(t.TempDir(), "w.whl")
		if err := os.WriteFile(p, []byte("not a zip"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := installWheel(p, lockWheel{Name: "demo-pkg", Version: "1.0"}, site, newBudget()); !errors.Is(err, ErrToolchain) {
			t.Fatalf("installWheel = %v, want ErrToolchain", err)
		}
	})
}
