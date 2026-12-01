package validate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/amezianechayer/rempart/internal/validate/toolexec"
)

// Checkov is installed from wheels pinned in the lock (ADR 0016): this file
// holds the grammar of the checkov section (D2).

type lockWheel struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Minors    []string `json:"minors"`
	File      string   `json:"file"`
	URL       string   `json:"url"`
	SHA256    string   `json:"sha256"`
	Published string   `json:"published"`
}

type lockCheckov struct {
	Version   string      `json:"version"`
	Published string      `json:"published"`
	Resolved  string      `json:"resolved"`
	Minors    []string    `json:"minors"`
	Exception string      `json:"exception"`
	Wheels    []lockWheel `json:"wheels"`
}

const (
	// pypiHost is the one host of the wheels.
	pypiHost = "files.pythonhosted.org"
	// maxWheels bounds the wheels of the section.
	maxWheels = 200
	// maxGlibcMinor is the glibc minor of the oldest host covered (ADR 0016
	// task 0: the most demanding wheel asks manylinux_2_28).
	maxGlibcMinor = 28
	// minExceptionRunes is the shortest justification of an exception.
	minExceptionRunes = 20
)

var (
	// checkovMinors is the closed list of the Python minors served (D4).
	checkovMinors = []string{"3.11", "3.12"}
	pep503Re      = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	pyVersionRe   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*((a|b|rc)[0-9]+)?(\.post[0-9]+)?$`)
	wheelURLRe    = regexp.MustCompile(`^https://files\.pythonhosted\.org/packages/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}/([^/]+)$`)
	manylinuxRe   = regexp.MustCompile(`^manylinux_2_([0-9]{1,3})_x86_64$`)
	cpTagRe       = regexp.MustCompile(`^cp3([0-9]{1,2})$`)
)

// minorOf is N of "3.N", -1 when m is not of that form.
func minorOf(m string) int {
	rest, ok := strings.CutPrefix(m, "3.")
	n, err := strconv.Atoi(rest)
	if !ok || err != nil || strconv.Itoa(n) != rest {
		return -1
	}
	return n
}

// platformOK reports whether every element of a dotted platform set is a
// manylinux x86_64 tag of glibc 2.28 at most (musllinux and other
// architectures refused).
func platformOK(set string) bool {
	for p := range strings.SplitSeq(set, ".") {
		switch p {
		case "manylinux1_x86_64", "manylinux2010_x86_64", "manylinux2014_x86_64":
			continue
		}
		m := manylinuxRe.FindStringSubmatch(p)
		if m == nil {
			return false
		}
		if n, err := strconv.Atoi(m[1]); err != nil || n > maxGlibcMinor {
			return false
		}
	}
	return true
}

// tagsServe reports whether the tags py-abi-platform of a wheel serve every
// minor of minors (D2): py3-none-any or py2.py3-none-any for any minor;
// cp3N-abi3 for minors from N; cp3M-cp3M for the minor M alone.
func tagsServe(py, abi, platform string, minors []string) bool {
	if abi == "none" {
		return (py == "py3" || py == "py2.py3") && platform == "any"
	}
	m := cpTagRe.FindStringSubmatch(py)
	if m == nil || platform == "any" || !platformOK(platform) {
		return false
	}
	n, _ := strconv.Atoi(m[1])
	switch abi {
	case "abi3":
		for _, minor := range minors {
			if minorOf(minor) < n {
				return false
			}
		}
		return true
	case py:
		return len(minors) == 1 && minorOf(minors[0]) == n
	}
	return false
}

// sortedSubset reports whether xs is a non-empty, sorted, repetition-free
// subset of of.
func sortedSubset(xs, of []string) bool {
	if len(xs) == 0 || !slices.IsSorted(xs) || len(slices.Compact(slices.Clone(xs))) != len(xs) {
		return false
	}
	for _, x := range xs {
		if !slices.Contains(of, x) {
			return false
		}
	}
	return true
}

// checkCheckov applies ADR 0016 D2 to the checkov section of a lock dated
// date with min_age_days minAge.
func checkCheckov(c lockCheckov, hosts []string, date string, minAge int) error {
	lockDay, err := time.Parse(time.DateOnly, date)
	if err != nil {
		return toolchainErr("lock date")
	}
	resolved, err := time.Parse(time.DateOnly, c.Resolved)
	if err != nil || resolved.After(lockDay) {
		return toolchainErr("checkov resolution date")
	}
	switch {
	case !slices.Contains(hosts, pypiHost):
		return toolchainErr("checkov host")
	case !pyVersionRe.MatchString(c.Version):
		return toolchainErr("checkov version")
	case !sortedSubset(c.Minors, checkovMinors):
		return toolchainErr("checkov minors")
	case c.Exception != "" && len([]rune(c.Exception)) < minExceptionRunes:
		return toolchainErr("checkov exception")
	case len(c.Wheels) == 0 || len(c.Wheels) > maxWheels:
		return toolchainErr("checkov wheel count")
	}
	latest := resolved.AddDate(0, 0, -minAge)
	perMinor := map[string]map[string]bool{}
	files := map[string]bool{}
	checkovSeen := false
	for _, w := range c.Wheels {
		parts := strings.Split(strings.TrimSuffix(w.File, ".whl"), "-")
		m := wheelURLRe.FindStringSubmatch(w.URL)
		published, err := time.Parse(time.DateOnly, w.Published)
		switch {
		case !pep503Re.MatchString(w.Name) || !pyVersionRe.MatchString(w.Version):
			return toolchainErr("checkov wheel name or version")
		case !strings.HasSuffix(w.File, ".whl") || len(parts) != 5 || files[w.File],
			parts[0] != strings.ReplaceAll(w.Name, "-", "_") || parts[1] != w.Version:
			return toolchainErr("checkov wheel file")
		case m == nil || m[1] != w.File || !assetRe.MatchString(w.File):
			return toolchainErr("checkov wheel url")
		case !sha256Re.MatchString(w.SHA256):
			return toolchainErr("checkov wheel hash")
		case err != nil || (c.Exception == "" && published.After(latest)):
			return toolchainErr("checkov wheel date")
		case !sortedSubset(w.Minors, c.Minors) || !tagsServe(parts[2], parts[3], parts[4], w.Minors):
			return toolchainErr("checkov wheel tags")
		}
		files[w.File] = true
		for _, minor := range w.Minors {
			if perMinor[minor] == nil {
				perMinor[minor] = map[string]bool{}
			}
			if perMinor[minor][w.Name] {
				return toolchainErr("checkov wheel repeated for a minor")
			}
			perMinor[minor][w.Name] = true
		}
		if w.Name == "checkov" {
			if w.Version != c.Version || w.Published != c.Published || !slices.Equal(w.Minors, c.Minors) {
				return toolchainErr("checkov wheel of the section")
			}
			checkovSeen = true
		}
	}
	if !checkovSeen {
		return toolchainErr("checkov wheel missing")
	}
	for _, minor := range c.Minors[1:] {
		if len(perMinor[minor]) != len(perMinor[c.Minors[0]]) {
			return toolchainErr("checkov distributions differ between minors")
		}
		for name := range perMinor[minor] {
			if !perMinor[c.Minors[0]][name] {
				return toolchainErr("checkov distributions differ between minors")
			}
		}
	}
	return nil
}

// cacheWheels is the directory of the wheels in the cache (ADR 0016 D1),
// shared with scripts/iac-tools.sh: wheels/<file>.
const cacheWheels = "wheels"

// loadCheckov installs Checkov in the private copy (ADR 0016 D3, D5, D6):
// the interpreter of the first minor of the lock the host has, copied and
// hashed; the fixed pyvenv.cfg; the wheels of that minor, each copied from
// the cache and checked by its sum, then extracted against its RECORD; the
// directories sealed. The tool checkov is that interpreter.
func (tc *Toolchain) loadCheckov(c lockCheckov, cacheDir string) error {
	minor := ""
	for _, m := range c.Minors {
		if _, err := os.Lstat(filepath.Join(pythonRoot, "usr/bin/python"+m)); err == nil {
			minor = m
			break
		}
	}
	if minor == "" {
		return toolchainErr("no python interpreter of a locked minor")
	}
	dir := filepath.Join(tc.private, "checkov")
	site := filepath.Join(dir, "lib", "python"+minor, "site-packages")
	for _, d := range []string{filepath.Join(dir, "bin"), site, filepath.Join(tc.private, "wheel")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("validate: checkov directories: %w", err)
		}
	}
	py := filepath.Join(dir, "bin", "python3")
	sum, err := systemPython(minor, py)
	if err != nil {
		return err
	}
	if err := writePyvenv(dir, minor); err != nil {
		return err
	}
	root, err := os.OpenRoot(site)
	if err != nil {
		return fmt.Errorf("validate: site-packages: %w", err)
	}
	defer func() { _ = root.Close() }()
	b := newBudget()
	for _, w := range c.Wheels {
		if !slices.Contains(w.Minors, minor) {
			continue
		}
		// The zip is read from a checked private copy only, removed after.
		copyPath := filepath.Join(tc.private, "wheel", w.File)
		if err := copyChecked(filepath.Join(cacheDir, cacheWheels, w.File), copyPath, w.SHA256, 0o400); err != nil {
			return err
		}
		err := installWheel(copyPath, w, root, b)
		if rerr := os.Remove(copyPath); err == nil && rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = fmt.Errorf("validate: wheel copy: %w", rerr)
		}
		if err != nil {
			return err
		}
	}
	if err := sealTree(filepath.Join(dir, "lib")); err != nil {
		return fmt.Errorf("validate: seal site-packages: %w", err)
	}
	tc.tools["checkov"] = toolexec.Tool{Name: "checkov", Version: c.Version, Path: py, SHA256: sum}
	tc.pythonMinor = minor
	return nil
}
