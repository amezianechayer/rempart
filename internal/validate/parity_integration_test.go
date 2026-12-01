//go:build integration

package validate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"
)

// ADR 0014 D6, ADR 0015 E5: normalize_findings.py, the normalization of the
// skill script, gives the same findings, fingerprint, score, omitted count
// and verdict as Normalize on the same raw outputs. The raw sets aim at the
// differences between the JSON decoders of Go and Python.

const normalizeScript = "../../.claude/skills/secure-iac-generation/scripts/normalize_findings.py"

// scriptReport is the output of normalize_findings.py.
type scriptReport struct {
	Findings    []loopsdomain.Finding `json:"findings"`
	Omitted     int                   `json:"omitted"`
	Fingerprint string                `json:"fingerprint"`
	Score       int                   `json:"score"`
	OK          bool                  `json:"ok"`
}

func paritySets() map[string]map[string][]byte {
	b := func(s string) []byte { return []byte(s) }
	trivy := func(misconf string) []byte {
		return b(`{"Results":[{"Target":"main.tf","Type":"terraform","MisconfSummary":{"Successes":1,"Failures":1},"Misconfigurations":[` + misconf + `]}]}`)
	}
	var many strings.Builder
	for i := range 150 {
		if i > 0 {
			many.WriteString(",")
		}
		fmt.Fprintf(&many, `{"AVDID":"AVD-%03d","Severity":"%s","Status":"FAIL","CauseMetadata":{"Resource":"r%03d","StartLine":%d}}`, i, []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}[i%4], i%7, i)
	}
	text := map[string]any{
		"issues": []any{map[string]any{
			"rule":    map[string]any{"name": "r\x1b[0m\u202e", "severity": "notice"},
			"message": "  \x1b[31mred\u202eok\u0085\a\u2066x\x00 \u00e9\U0001F600" + strings.Repeat("\u00e9", 600) + "  ",
			"range":   map[string]any{"filename": " a\u200f.tf", "start": map[string]any{"line": 3}},
		}},
		"errors": []any{map[string]any{"message": "\x7f\u061cdel"}},
	}
	rawText, err := json.Marshal(text)
	if err != nil {
		panic(err)
	}
	return map[string]map[string][]byte{
		"nominal": {
			"tofu-validate.json": b(rawTofu), "tflint.json": b(rawTflint), "checkov.json": b(rawCheckov),
			"trivy.json": b(rawTrivy), "rempart.json": b(rawRempart),
		},
		"clean": {
			"tofu-validate.json": b(`{"valid":true,"diagnostics":[]}`), "tflint.json": b(`{"issues":[],"errors":[]}`),
			"checkov.json": b(checkovOK), "trivy.json": b(trivyOK), "rempart.json": b(`[]`),
		},
		"nothing_analysed": {
			"trivy.json": b(`{"Results":null}`), "checkov.json": b(`{"passed":0,"failed":0,"skipped":0,"parsing_errors":0,"resource_count":0}`),
			"tofu-validate.json": b(`{"diagnostics":[]}`),
		},
		"scanner_completeness": {
			"trivy.json":   b(`{"Results":[{"Target":"a.tf","Type":"terraform","MisconfSummary":{"Successes":0,"Failures":0}},{"Target":"Chart.yaml","Type":"helm","MisconfSummary":{"Successes":2,"Failures":0}}]}`),
			"checkov.json": b(`[` + checkovOK + `,{"results":{"failed_checks":[],"parsing_errors":["x.tf"]},"summary":{"parsing_errors":1,"resource_count":1}}]`),
		},
		"scanner_complete_variants": {
			"trivy.json":   b(`{"Results":[{"Target":"a.tf","Type":"terraform","MisconfSummary":{"Successes":0,"Failures":0}},{"Target":"b.tf","Type":"terraform","MisconfSummary":{"Successes":1,"Failures":0}}]}`),
			"checkov.json": b(`{"results":{"failed_checks":[]},"summary":{"parsing_errors":0,"resource_count":3}}`),
		},
		"validate_coherence":   {"tofu-validate.json": b(`{"valid":true,"diagnostics":[{"severity":"error","summary":"s"}]}`)},
		"validate_coherence_2": {"tofu-validate.json": b(`{"valid":false,"diagnostics":[{"severity":"warning","summary":"s"}]}`)},
		"json_depth_3000":      {"trivy.json": b(strings.Repeat("[", 3000) + strings.Repeat("]", 3000))},
		"json_number_5000":     {"trivy.json": b(`{"Results":[{"Target":"a.tf","Type":"terraform","MisconfSummary":{"Successes":1,"Failures":1},"Misconfigurations":[{"AVDID":"X","Severity":"LOW","CauseMetadata":{"StartLine":` + strings.Repeat("7", 5000) + `}}]}]}`)},
		"json_bounds_edge": {
			"tflint.json":  b(`{"issues":[],"errors":[],"x":` + strings.Repeat("[", 63) + strings.Repeat("]", 63) + `,"n":` + strings.Repeat("1", 100) + `}`),
			"rempart.json": b(strings.Repeat("[", 65) + strings.Repeat("]", 65)),
			"trivy.json":   b(`{"Results":[{"Target":"a.tf","Type":"terraform","MisconfSummary":{"Successes":1,"Failures":0}}],"n":-` + strings.Repeat("1", 98) + `e5}`),
		},
		"none":         {},
		"checkov_list": {"checkov.json": b("[" + rawCheckov + "," + checkovOK + "]")},
		"checkov_severities": {"checkov.json": b(`{"summary":{"parsing_errors":0,"resource_count":6},"results":{"parsing_errors":[],"failed_checks":[
			{"check_id":"A","severity":null},{"check_id":"B"},{"check_id":"C","severity":""},{"check_id":"D","severity":"high"},
			{"check_id":"E","severity":"HIGH","file_line_range":[]},{"check_id":"","severity":"LOW","file_line_range":["7"]}]}}`)},
		"invalid_shapes": {
			"tofu-validate.json": b(`{"diagnostics":"x"}`), "tflint.json": b(`[]`), "checkov.json": b(`null`),
			"trivy.json": b(`{"Results":[{"Misconfigurations":"x"}]}`), "rempart.json": b(`{}`),
		},
		"invalid_syntax": {
			"tofu-validate.json": b(`{`), "tflint.json": b(``), "checkov.json": b(`{} ]`),
			"trivy.json": b(`{"Results":[]} x`), "rempart.json": b(`[] []`),
		},
		"python_only_json": {
			"trivy.json":   trivy(`{"AVDID":"X","Severity":"LOW","Status":"FAIL","CauseMetadata":{"StartLine":NaN}}`),
			"tflint.json":  b(`{"issues":[],"errors":[],"x":Infinity}`),
			"rempart.json": b("\ufeff[]"),
		},
		"invalid_utf8": {"tflint.json": append(b(`{"issues":[{"rule":{"name":"r","severity":"notice"},"message":"`), append([]byte{0xff, 0xfe}, b(`"}],"errors":[]}`)...)...)},
		"surrogates":   {"tflint.json": b(`{"issues":[{"rule":{"name":"\ud800r","severity":"notice"},"message":"a\udc00b\ud83d\ude00c","range":{"filename":"x.tf"}}],"errors":[]}`)},
		"unknown_severities": {
			"tofu-validate.json": b(`{"valid":false,"diagnostics":[{"severity":"fatal","summary":"s","detail":"d"},{"summary":"no severity"},{"severity":"warning","summary":"w"},{"severity":"error"}]}`),
			"tflint.json":        b(`{"issues":[{"rule":{"name":"r","severity":"fatal"}},{"rule":{"name":"s","severity":"ERROR"}},{"rule":"x"},{}],"errors":[{},{"message":7}]}`),
			"trivy.json":         trivy(`{"AVDID":"A","Severity":"UNKNOWN","Status":"FAIL"},{"ID":"B","Severity":"low"},{"Severity":"HIGH","Status":"PASS"},{"Status":"FAIL"}`),
			"rempart.json":       b(`[{"code":"X","source":"rempart","severity":"bogus","resource":"","file":"","line":0,"message":""}]`),
		},
		"lines": {"trivy.json": trivy(strings.Join([]string{
			`{"AVDID":"L1","Severity":"LOW","CauseMetadata":{"StartLine":7}}`,
			`{"AVDID":"L2","Severity":"LOW","CauseMetadata":{"StartLine":-1}}`,
			`{"AVDID":"L3","Severity":"LOW","CauseMetadata":{"StartLine":10000000}}`,
			`{"AVDID":"L4","Severity":"LOW","CauseMetadata":{"StartLine":10000001}}`,
			`{"AVDID":"L5","Severity":"LOW","CauseMetadata":{"StartLine":"12"}}`,
			`{"AVDID":"L6","Severity":"LOW","CauseMetadata":{"StartLine":3.0}}`,
			`{"AVDID":"L7","Severity":"LOW","CauseMetadata":{"StartLine":1e2}}`,
			`{"AVDID":"L8","Severity":"LOW","CauseMetadata":{"StartLine":true}}`,
			`{"AVDID":"L9","Severity":"LOW","CauseMetadata":{"StartLine":123456789012345678901234567890}}`,
			`{"AVDID":"L10","Severity":"LOW","CauseMetadata":{"StartLine":-0}}`,
			`{"AVDID":"L11","Severity":"LOW","CauseMetadata":"x"}`,
		}, ","))},
		"bounds":         {"trivy.json": trivy(many.String())},
		"untrusted_text": {"tflint.json": rawText},
		"duplicate_keys": {"tflint.json": b(`{"issues":[{"rule":{"name":"a","severity":"notice"}}],"errors":[],"issues":[{"rule":{"name":"b","severity":"warning"}}]}`)},
		"rempart_strict": {"rempart.json": b(`[{"code":"A","source":"rempart","severity":"low","resource":"","file":"","line":-5,"message":"m"},
			{"code":"B","source":"rempart","severity":"high","resource":"r","file":"f","line":10000000,"message":"m"}]`)},
		"rempart_uppercase_key": {"rempart.json": b(`[{"CODE":"A","source":"rempart","severity":"low","resource":"","file":"","line":0,"message":""}]`)},
		"rempart_float_line":    {"rempart.json": b(`[{"code":"A","source":"rempart","severity":"low","resource":"","file":"","line":3.0,"message":""}]`)},
		"rempart_null_field":    {"rempart.json": b(`[{"code":"A","source":null,"severity":"low","resource":"","file":"","line":0,"message":""}]`)},
		"rempart_missing_field": {"rempart.json": b(`[{"code":"A","source":"rempart","severity":"low","resource":"","file":"","line":0}]`)},
		"rempart_null":          {"rempart.json": b(`null`)},
		"rempart_bool_line":     {"rempart.json": b(`[{"code":"A","source":"rempart","severity":"low","resource":"","file":"","line":true,"message":""}]`)},
	}
}

func TestNormalizeParityWithScript(t *testing.T) {
	sets := paritySets()
	if len(sets) < 10 {
		t.Fatalf("%d raw sets, want at least 10", len(sets))
	}
	for name, raw := range sets {
		t.Run(name, func(t *testing.T) {
			want, err := Normalize(raw)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			for k, v := range raw {
				if err := os.WriteFile(filepath.Join(dir, k), v, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, "python3", "-I", normalizeScript, dir) //nolint:gosec // G204: the script of the skill, on a directory of this test.
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("normalize_findings.py: %v", err)
			}
			var got scriptReport
			dec := json.NewDecoder(strings.NewReader(string(out)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&got); err != nil {
				t.Fatalf("output of the script %q: %v", out, err)
			}
			if got.Findings == nil {
				got.Findings = []loopsdomain.Finding{}
			}
			if !reflect.DeepEqual(got.Findings, want.Findings) {
				for i := range max(len(got.Findings), len(want.Findings)) {
					var g, w loopsdomain.Finding
					if i < len(got.Findings) {
						g = got.Findings[i]
					}
					if i < len(want.Findings) {
						w = want.Findings[i]
					}
					if g != w {
						t.Errorf("finding %d:\n script %+v\n Go     %+v", i, g, w)
					}
				}
			}
			if got.Omitted != want.Omitted || got.Fingerprint != want.Fingerprint || got.Score != want.Score || got.OK != want.OK {
				t.Errorf("script: omitted %d, fingerprint %s, score %d, ok %v; Go: %d, %s, %d, %v",
					got.Omitted, got.Fingerprint, got.Score, got.OK, want.Omitted, want.Fingerprint, want.Score, want.OK)
			}
		})
	}
}
