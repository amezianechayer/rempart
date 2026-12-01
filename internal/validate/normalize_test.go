package validate

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"
)

// ADR 0014 D6: Normalize is pure and fails closed; a closed severity table per
// tool; tool messages are untrusted and bounded.

const (
	rawTofu = `{"format_version":"1.0","valid":false,"error_count":1,"warning_count":1,"diagnostics":[
	 {"severity":"error","summary":"Unsupported argument","detail":"x","range":{"filename":"main.tf","start":{"line":3}}},
	 {"severity":"warning","summary":"Deprecated","detail":"y","range":{"filename":"main.tf","start":{"line":4}}}]}`
	rawTflint  = `{"issues":[{"rule":{"name":"aws_instance_invalid_type","severity":"warning","link":""},"message":"bad type","range":{"filename":"main.tf","start":{"line":2}}}],"errors":[]}`
	rawCheckov = `{"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_AWS_18","check_name":"logging","resource":"aws_s3_bucket.b","file_path":"/main.tf","file_line_range":[1,5],"severity":null}]}}`
	rawTrivy   = `{"Results":[{"Target":"main.tf","Misconfigurations":[
	 {"AVDID":"AVD-AWS-0086","Severity":"HIGH","Status":"FAIL","Title":"t","Message":"m","CauseMetadata":{"Resource":"aws_s3_bucket.b","StartLine":4}},
	 {"AVDID":"AVD-AWS-0087","Severity":"LOW","Status":"PASS","Title":"t","Message":"m","CauseMetadata":{"Resource":"aws_s3_bucket.b","StartLine":4}}]}]}`
	rawRempart = `[{"code":"TOFU_FMT","source":"tofu","severity":"low","resource":"","file":"","line":0,"message":"unformatted files"}]`
)

func nominalRaw() map[string][]byte {
	return map[string][]byte{
		"tofu-validate.json": []byte(rawTofu), "tflint.json": []byte(rawTflint), "checkov.json": []byte(rawCheckov),
		"trivy.json": []byte(rawTrivy), "rempart.json": []byte(rawRempart),
	}
}

// codeSeverity maps source/code to the severity of each finding.
func codeSeverity(f []loopsdomain.Finding) map[string]loopsdomain.Severity {
	out := map[string]loopsdomain.Severity{}
	for _, x := range f {
		out[x.Source+"/"+x.Code] = x.Severity
	}
	return out
}

func TestNormalizeFailsClosed(t *testing.T) {
	t.Run("nominal", func(t *testing.T) {
		r, err := Normalize(nominalRaw())
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]loopsdomain.Severity{
			"tofu/TOFU_VALIDATE":               loopsdomain.SeverityCritical,
			"tflint/aws_instance_invalid_type": loopsdomain.SeverityMedium,
			"checkov/CKV_AWS_18":               loopsdomain.SeverityMedium, // Checkov without a platform key gives no severity
			"trivy/AVD-AWS-0086":               loopsdomain.SeverityHigh,
			"tofu/TOFU_FMT":                    loopsdomain.SeverityLow,
		}
		got := codeSeverity(r.Findings)
		if len(r.Findings) != len(want) {
			t.Errorf("%d findings, want %d (a tofu warning and a trivy PASS give none): %+v", len(r.Findings), len(want), r.Findings)
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: severity %q, want %q", k, got[k], v)
			}
		}
		if r.OK || r.Omitted != 0 {
			t.Errorf("OK %v, Omitted %d; want false, 0", r.OK, r.Omitted)
		}
		if r.Score != loopsdomain.Score(r.Findings) || r.Fingerprint != loopsdomain.Fingerprint(r.Findings) {
			t.Errorf("score %d, fingerprint %s: not those of loopsdomain", r.Score, r.Fingerprint)
		}
		sorted := loopsdomain.Sort(r.Findings)
		for i := range sorted {
			if sorted[i] != r.Findings[i] {
				t.Fatalf("findings not in the order of loopsdomain.Sort")
			}
		}
		for _, x := range r.Findings {
			if x.Source == "trivy" && (x.Resource != "aws_s3_bucket.b" || x.File != "main.tf" || x.Line != 4) {
				t.Errorf("trivy finding %+v: resource, file and line not kept", x)
			}
		}
	})
	t.Run("clean", func(t *testing.T) {
		r, err := Normalize(map[string][]byte{
			"tofu-validate.json": []byte(`{"valid":true,"diagnostics":[]}`), "tflint.json": []byte(`{"issues":[],"errors":[]}`),
			"checkov.json": []byte(`{"results":{"failed_checks":[]}}`), "trivy.json": []byte(`{"Results":[]}`), "rempart.json": []byte(`[]`),
		})
		if err != nil || !r.OK || len(r.Findings) != 0 || r.Score != 0 {
			t.Fatalf("clean outputs: %+v, %v; want OK and no finding", r, err)
		}
	})
	t.Run("checkov_list", func(t *testing.T) {
		r, err := Normalize(map[string][]byte{"checkov.json": []byte("[" + rawCheckov + "," + rawCheckov + "]")})
		if err != nil || len(r.Findings) != 2 {
			t.Fatalf("checkov list of two reports: %+v, %v; want 2 findings", r.Findings, err)
		}
	})
	for _, c := range []struct{ key, source, raw string }{
		{"tofu-validate.json", "tofu", ""},
		{"tofu-validate.json", "tofu", "{"},
		{"tofu-validate.json", "tofu", `{"diagnostics":"x"}`},
		{"tflint.json", "tflint", ""},
		{"tflint.json", "tflint", "[]"},
		{"tflint.json", "tflint", "null"},
		{"tflint.json", "tflint", `{"issues":"x"}`},
		{"checkov.json", "checkov", ""},
		{"checkov.json", "checkov", "{"},
		{"checkov.json", "checkov", `{"results":{"failed_checks":7}}`},
		{"checkov.json", "checkov", `"x"`},
		{"trivy.json", "trivy", ""},
		{"trivy.json", "trivy", "[]"},
		{"trivy.json", "trivy", `{"Results":[{"Misconfigurations":"x"}]}`},
		{"rempart.json", "rempart", ""},
		{"rempart.json", "rempart", "{}"},
		{"rempart.json", "rempart", `[{"code":"X","source":"rempart","severity":"low","resource":"","file":"","line":0,"message":"","extra":1}]`},
	} {
		t.Run(fmt.Sprintf("invalid_%s_%q", c.source, c.raw), func(t *testing.T) {
			r, err := Normalize(map[string][]byte{c.key: []byte(c.raw)})
			if err != nil {
				t.Fatal(err)
			}
			if r.OK || codeSeverity(r.Findings)[c.source+"/"+CodeToolOutputInvalid] != loopsdomain.SeverityCritical {
				t.Errorf("%s %q: %+v; want a critical TOOL_OUTPUT_INVALID from %s", c.key, c.raw, r.Findings, c.source)
			}
		})
	}
	for _, c := range []struct{ key, raw, source, code string }{
		{"tofu-validate.json", `{"diagnostics":[{"severity":"fatal","summary":"s","detail":"d"}]}`, "tofu", CodeTofuValidate},
		{"tflint.json", `{"issues":[{"rule":{"name":"r","severity":"fatal"},"message":"m","range":{"filename":"a.tf","start":{"line":1}}}],"errors":[]}`, "tflint", "r"},
		{"checkov.json", `{"results":{"failed_checks":[{"check_id":"CKV_X","check_name":"n","severity":"SEVERE"}]}}`, "checkov", "CKV_X"},
		{"trivy.json", `{"Results":[{"Target":"a.tf","Misconfigurations":[{"AVDID":"AVD-X","Severity":"UNKNOWN","Status":"FAIL"}]}]}`, "trivy", "AVD-X"},
		{"rempart.json", `[{"code":"X","source":"rempart","severity":"bogus","resource":"","file":"","line":0,"message":""}]`, "rempart", "X"},
	} {
		t.Run("unknown_severity_"+c.source, func(t *testing.T) {
			r, err := Normalize(map[string][]byte{c.key: []byte(c.raw)})
			if err != nil {
				t.Fatal(err)
			}
			if codeSeverity(r.Findings)[c.source+"/"+c.code] != loopsdomain.SeverityCritical || r.OK {
				t.Errorf("unknown severity of %s: %+v; want critical", c.source, r.Findings)
			}
		})
	}
	t.Run("tflint_errors", func(t *testing.T) {
		r, err := Normalize(map[string][]byte{"tflint.json": []byte(`{"issues":[],"errors":[{"message":"failed to load"}]}`)})
		if err != nil || codeSeverity(r.Findings)["tflint/"+CodeTflintError] != loopsdomain.SeverityHigh {
			t.Errorf("tflint errors: %+v, %v; want TFLINT_ERROR high", r.Findings, err)
		}
	})
	t.Run("unknown_key", func(t *testing.T) {
		if _, err := Normalize(map[string][]byte{"conftest.json": []byte("[]")}); err == nil {
			t.Error("an unknown raw output was accepted")
		}
	})
	t.Run("bounds", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(`{"Results":[{"Target":"a.tf","Misconfigurations":[`)
		for i := range 150 {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"AVDID":"AVD-%03d","Severity":"HIGH","Status":"FAIL","CauseMetadata":{"Resource":"r%03d","StartLine":%d}}`, i, i, i)
		}
		b.WriteString("]}]}")
		r, err := Normalize(map[string][]byte{"trivy.json": []byte(b.String())})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Findings) != 100 || r.Omitted != 50 || r.Score != 150*20 {
			t.Errorf("150 findings: %d rendered, %d omitted, score %d; want 100, 50, 3000", len(r.Findings), r.Omitted, r.Score)
		}
	})
	t.Run("line", func(t *testing.T) {
		for _, c := range []struct {
			line string
			want int
		}{{"7", 7}, {"-1", 0}, {"1000000000", 0}, {`"12"`, 0}, {"3.5", 0}, {"true", 0}, {"null", 0}, {"10000000", 10000000}} {
			raw := `{"Results":[{"Target":"a.tf","Misconfigurations":[{"AVDID":"AVD-X","Severity":"LOW","Status":"FAIL","CauseMetadata":{"StartLine":` + c.line + `}}]}]}`
			r, err := Normalize(map[string][]byte{"trivy.json": []byte(raw)})
			if err != nil || len(r.Findings) != 1 || r.Findings[0].Line != c.want {
				t.Errorf("line %s: %+v, %v; want %d", c.line, r.Findings, err, c.want)
			}
		}
	})
	t.Run("untrusted_text", func(t *testing.T) {
		msg := " \x1b[31mred\u202eok\u0085\a\u2066x\u0000 "
		quoted, err := json.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		raw := `{"issues":[{"rule":{"name":"r\u001b[0m","severity":"notice"},"message":` + string(quoted) + `,"range":{"filename":"a\u202e.tf","start":{"line":1}}}],"errors":[]}`
		r, err := Normalize(map[string][]byte{"tflint.json": []byte(raw)})
		if err != nil || len(r.Findings) != 1 {
			t.Fatalf("%+v, %v", r.Findings, err)
		}
		x := r.Findings[0]
		if want := `\u001b[31mred\u202eok\u0085\u0007\u2066x\u0000`; x.Message != want {
			t.Errorf("message %q, want %q", x.Message, want)
		}
		if x.Code != `r\u001b[0m` || x.File != `a\u202e.tf` {
			t.Errorf("code %q, file %q: not escaped", x.Code, x.File)
		}
		long := strings.Repeat("é", 600)
		r, err = Normalize(map[string][]byte{"tflint.json": []byte(`{"issues":[{"rule":{"name":"r","severity":"notice"},"message":"` + long + `","range":{"filename":"a.tf","start":{"line":1}}}],"errors":[]}`)})
		if err != nil || utf8.RuneCountInString(r.Findings[0].Message) != 500 {
			t.Errorf("a message of 600 runes: %d runes, %v; want 500", utf8.RuneCountInString(r.Findings[0].Message), err)
		}
	})
}
