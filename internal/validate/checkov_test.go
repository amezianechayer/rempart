package validate

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// checkovWheel is one wheel of the checkov section of a test lock (ADR 0016
// D2): the URL is the PyPI form for file, its sum a fixed hex string.
func checkovWheel(name, version, tags, published string, minors ...string) map[string]any {
	file := strings.ReplaceAll(name, "-", "_") + "-" + version + "-" + tags + ".whl"
	ms := make([]any, 0, len(minors))
	for _, m := range minors {
		ms = append(ms, m)
	}
	return map[string]any{
		"name": name, "version": version, "minors": ms, "file": file,
		"url":       "https://files.pythonhosted.org/packages/09/e3/" + strings.Repeat("ab", 30) + "/" + file,
		"sha256":    strings.Repeat("e", 64),
		"published": published,
	}
}

// checkovSection is a checkov section in the closed form of ADR 0016 D2: a
// pure wheel, a native wheel per minor, an abi3 wheel, a py2.py3 wheel.
func checkovSection() map[string]any {
	return map[string]any{
		"version": "3.4.5", "published": "2026-11-12", "resolved": "2026-11-26",
		"minors": []any{"3.11", "3.12"}, "exception": "",
		"wheels": []any{
			checkovWheel("checkov", "3.4.5", "py3-none-any", "2026-11-12", "3.11", "3.12"),
			checkovWheel("pyyaml", "6.0.3", "cp311-cp311-manylinux2014_x86_64.manylinux_2_17_x86_64", "2025-09-25", "3.11"),
			checkovWheel("pyyaml", "6.0.3", "cp312-cp312-manylinux_2_28_x86_64", "2025-09-25", "3.12"),
			checkovWheel("rpds-py", "0.29.0", "cp310-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64", "2025-11-16", "3.11", "3.12"),
			checkovWheel("six", "1.17.0", "py2.py3-none-any", "2024-12-04", "3.11", "3.12"),
		},
	}
}

func urlOf(w map[string]any) string  { u, _ := w["url"].(string); return u }
func fileOf(w map[string]any) string { u, _ := w["file"].(string); return u }

func checkovOf(f fixture) map[string]any {
	c, _ := f.lock["checkov"].(map[string]any)
	return c
}

func wheelOf(f fixture, i int) map[string]any {
	ws, _ := checkovOf(f)["wheels"].([]any)
	w, _ := ws[i].(map[string]any)
	return w
}

// replaceWheel puts a wheel built like checkovWheel at index i.
func replaceWheel(i int, name, version, tags, published string, minors ...string) func(fixture) {
	return func(f fixture) {
		ws, _ := checkovOf(f)["wheels"].([]any)
		ws[i] = checkovWheel(name, version, tags, published, minors...)
	}
}

// TestCheckovLockGrammar proves ADR 0016 D2 (T143, obligation (ir)) on
// parseLock: lock_version 2, a mandatory checkov section, each wheel a PyPI
// URL of its own file, tags compatible with each minor it serves, one wheel
// per distribution and minor, the same distributions for every minor, Checkov
// itself at the locked version, and the 14-day rule unless an exception.
func TestCheckovLockGrammar(t *testing.T) {
	accepted := map[string]func(fixture){
		"valid": func(fixture) {},
		"exception_admits_recent": func(f fixture) {
			checkovOf(f)["exception"] = "security fix of CVE-2026-0001 in pyyaml"
			wheelOf(f, 1)["published"] = "2026-11-25"
		},
		"one_minor": func(f fixture) {
			c := checkovOf(f)
			c["minors"] = []any{"3.12"}
			c["wheels"] = []any{
				checkovWheel("checkov", "3.4.5", "py3-none-any", "2026-11-12", "3.12"),
				checkovWheel("pyyaml", "6.0.3", "cp312-cp312-manylinux_2_28_x86_64", "2025-09-25", "3.12"),
			}
		},
	}
	for name, mutate := range accepted {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			mutate(f)
			lf, err := parseLock(f.json(t))
			if err != nil {
				t.Fatalf("parseLock = %v, want the lock accepted", err)
			}
			if lf.Checkov.Version != "3.4.5" || len(lf.Checkov.Wheels) == 0 {
				t.Fatalf("parseLock: checkov section %+v not decoded", lf.Checkov)
			}
		})
	}
	tooMany := func(f fixture) {
		ws := []any{checkovWheel("checkov", "3.4.5", "py3-none-any", "2026-11-12", "3.11", "3.12")}
		for i := range 200 {
			ws = append(ws, checkovWheel(fmt.Sprintf("dist%d", i), "1.0.0", "py3-none-any", "2025-01-01", "3.11", "3.12"))
		}
		checkovOf(f)["wheels"] = ws
	}
	refused := map[string]func(fixture){
		"section_missing": func(f fixture) { delete(f.lock, "checkov") },
		"lock_version_1":  func(f fixture) { f.lock["lock_version"] = 1 },
		"host_missing":    func(f fixture) { f.lock["hosts"] = []any{"github.com", "releases.hashicorp.com"} },
		"host_unknown": func(f fixture) {
			f.lock["hosts"] = []any{"github.com", "releases.hashicorp.com", "files.pythonhosted.org", "pypi.evil.example"}
		},
		"unknown_field":         func(f fixture) { wheelOf(f, 0)["requires"] = "x" },
		"minor_unknown":         func(f fixture) { checkovOf(f)["minors"] = []any{"3.11", "3.13"} },
		"minors_empty":          func(f fixture) { checkovOf(f)["minors"] = []any{} },
		"minors_repeated":       func(f fixture) { checkovOf(f)["minors"] = []any{"3.11", "3.11", "3.12"} },
		"wheel_minor_unlisted":  func(f fixture) { wheelOf(f, 4)["minors"] = []any{"3.10", "3.11", "3.12"} },
		"wheel_minors_empty":    func(f fixture) { wheelOf(f, 4)["minors"] = []any{} },
		"exception_short":       func(f fixture) { checkovOf(f)["exception"] = "security fix" },
		"too_recent":            func(f fixture) { wheelOf(f, 1)["published"] = "2026-11-13" },
		"published_not_date":    func(f fixture) { wheelOf(f, 4)["published"] = "2024-12-4" },
		"resolved_after_date":   func(f fixture) { checkovOf(f)["resolved"] = "2026-11-27" },
		"checkov_other_version": func(f fixture) { checkovOf(f)["version"] = "3.4.4" },
		"checkov_absent":        replaceWheel(0, "checkov-x", "3.4.5", "py3-none-any", "2026-11-12", "3.11", "3.12"),
		"checkov_not_all_minors": func(f fixture) {
			wheelOf(f, 0)["minors"] = []any{"3.11"}
		},
		"checkov_published_mismatch": func(f fixture) { checkovOf(f)["published"] = "2026-11-01" },
		"url_other_host": func(f fixture) {
			w := wheelOf(f, 4)
			w["url"] = strings.Replace(urlOf(w), "files.pythonhosted.org", "pypi.evil.example", 1)
		},
		"url_http": func(f fixture) {
			w := wheelOf(f, 4)
			w["url"] = strings.Replace(urlOf(w), "https://", "http://", 1)
		},
		"url_short_digest": func(f fixture) {
			w := wheelOf(f, 4)
			w["url"] = strings.Replace(urlOf(w), strings.Repeat("ab", 30), strings.Repeat("ab", 29), 1)
		},
		"url_dot_segments": func(f fixture) {
			w := wheelOf(f, 4)
			w["url"] = "https://files.pythonhosted.org/packages/09/e3/" + strings.Repeat("ab", 30) + "/../" + fileOf(w)
		},
		"url_query": func(f fixture) {
			w := wheelOf(f, 4)
			w["url"] = urlOf(w) + "?x=1"
		},
		"url_other_file": func(f fixture) {
			w := wheelOf(f, 4)
			w["url"] = "https://files.pythonhosted.org/packages/09/e3/" + strings.Repeat("ab", 30) + "/six-1.16.0-py2.py3-none-any.whl"
		},
		"file_other_version":  func(f fixture) { wheelOf(f, 4)["version"] = "1.16.0" },
		"file_build_tag":      replaceWheel(4, "six", "1.17.0", "1-py2.py3-none-any", "2024-12-04", "3.11", "3.12"),
		"name_not_normalized": func(f fixture) { wheelOf(f, 4)["name"] = "Six" },
		"name_underscore":     replaceWheel(3, "rpds_py", "0.29.0", "cp310-abi3-manylinux_2_17_x86_64", "2025-11-16", "3.11", "3.12"),
		"version_loose":       replaceWheel(4, "six", "1.17.0-x", "py2.py3-none-any", "2024-12-04", "3.11", "3.12"),
		"sha256_upper":        func(f fixture) { wheelOf(f, 4)["sha256"] = strings.Repeat("E", 64) },
		"musllinux":           replaceWheel(2, "pyyaml", "6.0.3", "cp312-cp312-musllinux_1_2_x86_64", "2025-09-25", "3.12"),
		"glibc_too_new":       replaceWheel(2, "pyyaml", "6.0.3", "cp312-cp312-manylinux_2_31_x86_64", "2025-09-25", "3.12"),
		"other_arch":          replaceWheel(2, "pyyaml", "6.0.3", "cp312-cp312-manylinux_2_17_aarch64", "2025-09-25", "3.12"),
		"dotted_set_one_foreign": replaceWheel(2, "pyyaml", "6.0.3",
			"cp312-cp312-manylinux_2_17_x86_64.musllinux_1_2_x86_64", "2025-09-25", "3.12"),
		"native_any":     replaceWheel(2, "pyyaml", "6.0.3", "cp312-cp312-any", "2025-09-25", "3.12"),
		"cp_other_minor": replaceWheel(2, "pyyaml", "6.0.3", "cp311-cp311-manylinux_2_28_x86_64", "2025-09-25", "3.12"),
		"cp_two_minors":  replaceWheel(2, "pyyaml", "6.0.3", "cp312-cp312-manylinux_2_28_x86_64", "2025-09-25", "3.11", "3.12"),
		"abi3_too_new":   replaceWheel(3, "rpds-py", "0.29.0", "cp312-abi3-manylinux_2_17_x86_64", "2025-11-16", "3.11", "3.12"),
		"pure_platform":  replaceWheel(4, "six", "1.17.0", "py3-none-manylinux_2_17_x86_64", "2024-12-04", "3.11", "3.12"),
		"python2_only":   replaceWheel(4, "six", "1.17.0", "py2-none-any", "2024-12-04", "3.11", "3.12"),
		"other_impl":     replaceWheel(2, "pyyaml", "6.0.3", "pp312-pypy312_pp73-manylinux_2_17_x86_64", "2025-09-25", "3.12"),
		"two_wheels_minor": func(f fixture) {
			c := checkovOf(f)
			ws, _ := c["wheels"].([]any)
			c["wheels"] = append(ws, checkovWheel("six", "1.16.0", "py2.py3-none-any", "2021-05-05", "3.11"))
		},
		"distribution_sets_differ": func(f fixture) {
			c := checkovOf(f)
			ws, _ := c["wheels"].([]any)
			c["wheels"] = append(ws[:2:2], ws[3:]...) // pyyaml for 3.12 removed
		},
		"duplicate_wheel": func(f fixture) {
			c := checkovOf(f)
			ws, _ := c["wheels"].([]any)
			c["wheels"] = append(ws, checkovWheel("six", "1.17.0", "py2.py3-none-any", "2024-12-04", "3.11", "3.12"))
		},
		"too_many_wheels": tooMany,
	}
	for name, mutate := range refused {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			mutate(f)
			if _, err := parseLock(f.json(t)); !errors.Is(err, ErrToolchain) {
				t.Fatalf("parseLock = %v, want ErrToolchain", err)
			}
		})
	}
}
