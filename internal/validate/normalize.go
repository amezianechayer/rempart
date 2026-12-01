package validate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	loopsdomain "github.com/amezianechayer/rempart/internal/loops/domain"
	vdomain "github.com/amezianechayer/rempart/internal/validate/domain"
)

// Codes of the findings that Rempart itself produces for the tools (ADR 0014
// D6): every one is critical but TOFU_FMT (low) and TFLINT_ERROR (high).
const (
	CodeToolMissing              = "TOOL_MISSING"
	CodeToolFailed               = "TOOL_FAILED"
	CodeToolOutputInvalid        = "TOOL_OUTPUT_INVALID"
	CodeToolIsolationUnavailable = "TOOL_ISOLATION_UNAVAILABLE"
	CodeTofuFmt                  = "TOFU_FMT"
	CodeTofuValidate             = "TOFU_VALIDATE"
	CodeTflintError              = "TFLINT_ERROR"
)

// MaxFindings is the number of findings a report renders, the most severe
// first; the others are counted (D6).
const MaxFindings = 100

const (
	maxTextRunes = 500
	maxLine      = 10_000_000
)

// rawSources maps the closed list of raw outputs to their source.
var rawSources = map[string]string{
	"tofu-validate.json": "tofu",
	"tflint.json":        "tflint",
	"checkov.json":       "checkov",
	"trivy.json":         "trivy",
	"rempart.json":       "rempart",
}

// Closed severity tables, by tool: any other value is critical (D6).
var (
	tflintSeverity = map[string]loopsdomain.Severity{"error": loopsdomain.SeverityHigh, "warning": loopsdomain.SeverityMedium, "notice": loopsdomain.SeverityLow}
	upperSeverity  = map[string]loopsdomain.Severity{
		"LOW": loopsdomain.SeverityLow, "MEDIUM": loopsdomain.SeverityMedium,
		"HIGH": loopsdomain.SeverityHigh, "CRITICAL": loopsdomain.SeverityCritical,
	}
	rempartSeverity = map[string]loopsdomain.Severity{
		"info": loopsdomain.SeverityInfo, "low": loopsdomain.SeverityLow, "medium": loopsdomain.SeverityMedium,
		"high": loopsdomain.SeverityHigh, "critical": loopsdomain.SeverityCritical,
	}
)

// errShape marks a raw output whose structure is not the one of its tool.
var errShape = fmt.Errorf("unexpected shape")

// Normalize turns the raw outputs of the tools (keys in the closed list of
// rawSources) into a report: pure, total, failing closed. An unreadable
// output, or one of an unexpected shape, gives a critical TOOL_OUTPUT_INVALID
// of its tool and none of its findings; an unknown severity is critical; every
// text field is escaped and bounded. It is the reference of
// normalize_findings.py (same findings, fingerprint and score).
func Normalize(raw map[string][]byte) (vdomain.Report, error) {
	var all []loopsdomain.Finding
	for _, key := range slices.Sorted(func(yield func(string) bool) {
		for k := range raw {
			if !yield(k) {
				return
			}
		}
	}) {
		source, ok := rawSources[key]
		if !ok {
			return vdomain.Report{}, fmt.Errorf("validate: unknown raw output %q", key)
		}
		f, err := parseRaw(source, raw[key])
		if err != nil {
			f = []loopsdomain.Finding{{
				Code: CodeToolOutputInvalid, Source: source, Severity: loopsdomain.SeverityCritical,
				Message: "unreadable output of " + source,
			}}
		}
		all = append(all, f...)
	}
	return newReport(all), nil
}

// newReport sorts, bounds, scores and fingerprints all.
func newReport(all []loopsdomain.Finding) vdomain.Report {
	sorted := loopsdomain.Sort(all)
	n := min(MaxFindings, len(sorted))
	r := vdomain.Report{
		Findings:    append([]loopsdomain.Finding{}, sorted[:n]...),
		Omitted:     len(sorted) - n,
		Fingerprint: loopsdomain.Fingerprint(all),
		Score:       loopsdomain.Score(all),
		OK:          true,
	}
	for _, x := range all {
		if x.Severity.Weight() >= loopsdomain.SeverityMedium.Weight() {
			r.OK = false
		}
	}
	return r
}

func parseRaw(source string, raw []byte) ([]loopsdomain.Finding, error) {
	if !utf8.Valid(raw) {
		return nil, errShape
	}
	v, err := decodeOne(raw)
	if err != nil {
		return nil, err
	}
	switch source {
	case "rempart":
		return parseRempart(v)
	case "tofu":
		return parseTofu(v)
	case "tflint":
		return parseTflint(v)
	case "checkov":
		return parseCheckov(v)
	default:
		return parseTrivy(v)
	}
}

// Bounds of a raw output, common to Go and Python (obligation (iv), T176):
// nesting depth and length of a number, checked before any decoding.
const (
	maxJSONDepth     = 64
	maxJSONNumberLen = 100
)

// withinBounds scans raw outside its strings: a nesting deeper than
// maxJSONDepth, or a run of number characters longer than maxJSONNumberLen,
// is refused.
func withinBounds(raw []byte) bool {
	depth, run := 0, 0
	inString, escape := false, false
	for _, c := range raw {
		if inString {
			switch {
			case escape:
				escape = false
			case c == '\\':
				escape = true
			case c == '"':
				inString = false
			}
			continue
		}
		if strings.IndexByte("-+.eE0123456789", c) >= 0 {
			if run++; run > maxJSONNumberLen {
				return false
			}
			continue
		}
		run = 0
		switch c {
		case '"':
			inString = true
		case '[', '{':
			if depth++; depth > maxJSONDepth {
				return false
			}
		case ']', '}':
			depth--
		}
	}
	return true
}

// decodeOne decodes exactly one JSON value, within the bounds, numbers kept
// as written: only JSON whitespace may follow it (json.Decoder.More would let
// a "]" through, which Python refuses).
func decodeOne(raw []byte) (any, error) {
	if !withinBounds(raw) {
		return nil, errShape
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if len(bytes.Trim(raw[dec.InputOffset():], " \t\r\n")) != 0 {
		return nil, errShape
	}
	return v, nil
}

// object returns v as an object; an absent or null value is an empty object
// when lenient.
func object(v any, lenient bool) (map[string]any, error) {
	switch x := v.(type) {
	case map[string]any:
		return x, nil
	case nil:
		if lenient {
			return map[string]any{}, nil
		}
	}
	return nil, errShape
}

// array returns v as an array; an absent or null value is empty.
func array(v any) ([]any, error) {
	switch x := v.(type) {
	case []any:
		return x, nil
	case nil:
		return nil, nil
	}
	return nil, errShape
}

// objects returns v as an array of objects.
func objects(v any) ([]map[string]any, error) {
	a, err := array(v)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(a))
	for _, e := range a {
		o, err := object(e, false)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

// sub returns the object at key, an empty one when it is not an object.
func sub(o map[string]any, key string) map[string]any {
	if x, ok := o[key].(map[string]any); ok {
		return x
	}
	return map[string]any{}
}

// text returns the string at key, "" for any other value.
func text(o map[string]any, key string) string {
	s, _ := o[key].(string)
	return s
}

// lineOf returns v as a line: an integer in [0, maxLine], else 0.
func lineOf(v any) int {
	n, ok := v.(json.Number)
	if !ok {
		return 0
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil || i < 0 || i > maxLine {
		return 0
	}
	return int(i)
}

// intOf returns v as an integer, -1 when it is not one.
func intOf(v any) int64 {
	n, ok := v.(json.Number)
	if !ok {
		return -1
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil {
		return -1
	}
	return i
}

// finding builds a finding with every text field escaped and bounded.
func finding(code, source string, sev loopsdomain.Severity, resource, file string, line int, message string) loopsdomain.Finding {
	return loopsdomain.Finding{
		Code: untrusted(code), Source: untrusted(source), Severity: sev,
		Resource: untrusted(resource), File: untrusted(file), Line: line, Message: untrusted(message),
	}
}

// untrusted escapes the C0 and C1 controls, DEL and the bidirectional
// controls as \uXXXX (an ANSI sequence loses its escape), trims the ASCII
// spaces at both ends and keeps maxTextRunes runes at most.
func untrusted(s string) string {
	var b strings.Builder
	for _, r := range s {
		if escaped(r) {
			fmt.Fprintf(&b, `\u%04x`, r)
			continue
		}
		b.WriteRune(r)
	}
	out := strings.Trim(b.String(), " ")
	if utf8.RuneCountInString(out) > maxTextRunes {
		out = string([]rune(out)[:maxTextRunes])
	}
	return out
}

func escaped(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

func parseTofu(v any) ([]loopsdomain.Finding, error) {
	top, err := object(v, false)
	if err != nil {
		return nil, err
	}
	diags, err := objects(top["diagnostics"])
	if err != nil {
		return nil, err
	}
	// Obligation (ix): valid agrees with the error diagnostics.
	valid, ok := top["valid"].(bool)
	hasError := slices.ContainsFunc(diags, func(d map[string]any) bool { return text(d, "severity") != "warning" })
	if !ok || valid == hasError {
		return nil, errShape
	}
	var out []loopsdomain.Finding
	for _, d := range diags {
		sev := loopsdomain.SeverityCritical // "error", and any unknown value
		if text(d, "severity") == "warning" {
			continue
		}
		rng := sub(d, "range")
		out = append(out, finding(CodeTofuValidate, "tofu", sev, "", text(rng, "filename"),
			lineOf(sub(rng, "start")["line"]), text(d, "summary")+": "+text(d, "detail")))
	}
	return out, nil
}

func parseTflint(v any) ([]loopsdomain.Finding, error) {
	top, err := object(v, false)
	if err != nil {
		return nil, err
	}
	issues, err := objects(top["issues"])
	if err != nil {
		return nil, err
	}
	errs, err := objects(top["errors"])
	if err != nil {
		return nil, err
	}
	var out []loopsdomain.Finding
	for _, i := range issues {
		rule, rng := sub(i, "rule"), sub(i, "range")
		sev, ok := tflintSeverity[text(rule, "severity")]
		if !ok {
			sev = loopsdomain.SeverityCritical
		}
		code := text(rule, "name")
		if code == "" {
			code = "TFLINT"
		}
		out = append(out, finding(code, "tflint", sev, "", text(rng, "filename"), lineOf(sub(rng, "start")["line"]), text(i, "message")))
	}
	for _, e := range errs {
		out = append(out, finding(CodeTflintError, "tflint", loopsdomain.SeverityHigh, "", "", 0, text(e, "message")))
	}
	return out, nil
}

func parseCheckov(v any) ([]loopsdomain.Finding, error) {
	var reports []map[string]any
	switch x := v.(type) {
	case map[string]any:
		reports = []map[string]any{x}
	case []any:
		var err error
		if reports, err = objects(x); err != nil {
			return nil, err
		}
	default:
		return nil, errShape
	}
	if len(reports) == 0 {
		return nil, errShape
	}
	var out []loopsdomain.Finding
	for _, r := range reports {
		results, err := object(r["results"], true)
		if err != nil {
			return nil, err
		}
		// Obligation (ip): a report that parsed everything and analysed
		// resources.
		summary, ok := r["summary"].(map[string]any)
		if !ok || intOf(summary["parsing_errors"]) != 0 || intOf(summary["resource_count"]) <= 0 {
			return nil, errShape
		}
		if pe, err := array(results["parsing_errors"]); err != nil || len(pe) > 0 {
			return nil, errShape
		}
		failed, err := objects(results["failed_checks"])
		if err != nil {
			return nil, err
		}
		for _, c := range failed {
			sev := loopsdomain.SeverityMedium // Checkov without a platform key gives no severity
			if s, present := c["severity"]; present && s != nil {
				var ok bool
				if sev, ok = upperSeverity[text(c, "severity")]; !ok {
					sev = loopsdomain.SeverityCritical
				}
			}
			code := text(c, "check_id")
			if code == "" {
				code = "CHECKOV"
			}
			line := 0
			if rng, ok := c["file_line_range"].([]any); ok && len(rng) > 0 {
				line = lineOf(rng[0])
			}
			out = append(out, finding(code, "checkov", sev, text(c, "resource"), text(c, "file_path"), line, text(c, "check_name")))
		}
	}
	return out, nil
}

func parseTrivy(v any) ([]loopsdomain.Finding, error) {
	top, err := object(v, false)
	if err != nil {
		return nil, err
	}
	results, err := objects(top["Results"])
	if err != nil {
		return nil, err
	}
	// Obligation (ip): at least one Terraform result that ran checks.
	if !slices.ContainsFunc(results, func(res map[string]any) bool {
		s := sub(res, "MisconfSummary")
		return text(res, "Type") == "terraform" && intOf(s["Successes"])+intOf(s["Failures"]) > 0
	}) {
		return nil, errShape
	}
	var out []loopsdomain.Finding
	for _, res := range results {
		misconf, err := objects(res["Misconfigurations"])
		if err != nil {
			return nil, err
		}
		for _, m := range misconf {
			if text(m, "Status") == "PASS" {
				continue
			}
			sev, ok := upperSeverity[text(m, "Severity")]
			if !ok {
				sev = loopsdomain.SeverityCritical
			}
			code := text(m, "AVDID")
			if code == "" {
				code = text(m, "ID")
			}
			if code == "" {
				code = "TRIVY"
			}
			cause := sub(m, "CauseMetadata")
			out = append(out, finding(code, "trivy", sev, text(cause, "Resource"), text(res, "Target"),
				lineOf(cause["StartLine"]), text(m, "Title")+": "+text(m, "Message")))
		}
	}
	return out, nil
}

// rempartFields are the exact keys of a finding written by Rempart itself
// (static gate, fmt, tool failures): every one present, no other, each of its
// type (a key is never matched without its case).
var rempartFields = []string{"code", "source", "severity", "resource", "file", "line", "message"}

func parseRempart(v any) ([]loopsdomain.Finding, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errShape
	}
	out := make([]loopsdomain.Finding, 0, len(list))
	for _, e := range list {
		o, ok := e.(map[string]any)
		if !ok || len(o) != len(rempartFields) {
			return nil, errShape
		}
		str := map[string]string{}
		for _, k := range rempartFields {
			if k == "line" {
				continue
			}
			s, ok := o[k].(string)
			if !ok {
				return nil, errShape
			}
			str[k] = s
		}
		n, ok := o["line"].(json.Number)
		if !ok {
			return nil, errShape
		}
		line, err := strconv.ParseInt(string(n), 10, 64)
		if err != nil {
			return nil, errShape
		}
		if line < 0 || line > maxLine {
			line = 0
		}
		sev, ok := rempartSeverity[str["severity"]]
		if !ok {
			sev = loopsdomain.SeverityCritical
		}
		out = append(out, finding(str["code"], str["source"], sev, str["resource"], str["file"], int(line), str["message"]))
	}
	return out, nil
}
