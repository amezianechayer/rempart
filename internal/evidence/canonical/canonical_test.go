package canonical

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

// TestCanonicalRFC8785Vectors (ADR 0017 D10): on the subset (no floats),
// the output is the JCS form of RFC 8785: keys sorted by UTF-16 code
// units, strings escaped as ECMAScript does, no insignificant space.
func TestCanonicalRFC8785Vectors(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{
			// RFC 8785, section 3.2.3: sorting of properties.
			"sorting",
			`{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`,
			"{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
		},
		{
			// RFC 8785, section 3.2.2.2: serialization of strings.
			"strings",
			`{"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/"}`,
			"{\"string\":\"\u20ac$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}",
		},
		{"literals", `{"literals":[null,true,false]}`, `{"literals":[null,true,false]}`},
		{"short_escapes", `["\b\f\n\r\t\u0001\u001f"]`, `["\b\f\n\r\t\u0001\u001f"]`},
		{"no_html_escape", `["<a>&</a>","\u2028\u2029"]`, "[\"<a>&</a>\",\"\u2028\u2029\"]"},
		{"nested_and_space", "{ \"b\" : [ 1 , { \"z\" : 0 , \"a\" : -9007199254740991 } ] , \"a\" : { } }", `{"a":{},"b":[1,{"a":-9007199254740991,"z":0}]}`},
		{"integers", `[0,-0,9007199254740991,-1]`, `[0,0,9007199254740991,-1]`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := CanonicalJSON([]byte(c.in))
			if err != nil {
				t.Fatalf("CanonicalJSON: %v", err)
			}
			if string(got) != c.want {
				t.Fatalf("got  %s\nwant %s", got, c.want)
			}
			// Idempotence: the canonical form of the canonical form.
			again, err := CanonicalJSON(got)
			if err != nil || !bytes.Equal(again, got) {
				t.Errorf("not idempotent: %s, %v", again, err)
			}
		})
	}
}

// TestCanonicalRefusesOutsideSubset: floats, integers outside the safe
// range, invalid UTF-8, duplicate keys and types outside JSON are errors,
// never a silent rendering.
func TestCanonicalRefusesOutsideSubset(t *testing.T) {
	raw := []string{
		`1.5`, `1.0`, `1e3`, `-0.0`, `9007199254740992`, `-9007199254740992`,
		"\"\xff\"", "{\"\xc3\x28\":1}", `{"a":1,"a":2}`, `{"a":1} {"b":2}`, ``, `[1,]`,
	}
	for _, in := range raw {
		if got, err := CanonicalJSON([]byte(in)); !errors.Is(err, ErrNotCanonical) {
			t.Errorf("CanonicalJSON(%q) = %s, %v; want ErrNotCanonical", in, got, err)
		}
	}
	values := []any{
		1.5, float32(2), int64(1 << 53), -int64(1 << 53), uint64(1 << 60), "\xff",
		map[string]any{"\xff": 1},
		json.Number("1.5"), json.Number("x"),
		struct{}{},
		[]int{1},
		map[int]any{1: 1},
	}
	for _, v := range values {
		if got, err := Canonical(v); !errors.Is(err, ErrNotCanonical) {
			t.Errorf("Canonical(%#v) = %s, %v; want ErrNotCanonical", v, got, err)
		}
	}
}

// TestCanonicalGoValues: the generic values of encoding/json and Go integers
// in the safe range are accepted; CanonicalOf renders a struct through its
// JSON encoding.
func TestCanonicalGoValues(t *testing.T) {
	got, err := Canonical(map[string]any{"b": []any{int64(2), 3, json.Number("4"), nil, true, "x"}, "a": map[string]any{}})
	if err != nil || string(got) != `{"a":{},"b":[2,3,4,null,true,"x"]}` {
		t.Errorf("Canonical = %s, %v", got, err)
	}
	type inner struct {
		Z string `json:"z"`
		A int    `json:"a,omitempty"`
	}
	type outer struct {
		Name  string  `json:"name"`
		Items []inner `json:"items"`
		Opt   *inner  `json:"opt"`
	}
	got, err = CanonicalOf(outer{Name: "<n>", Items: []inner{{Z: "é", A: 1}, {Z: ""}}})
	if err != nil || string(got) != `{"items":[{"a":1,"z":"é"},{"z":""}],"name":"<n>","opt":null}` {
		t.Errorf("CanonicalOf = %s, %v", got, err)
	}
	if _, err := CanonicalOf(struct{ F float64 }{1.25}); !errors.Is(err, ErrNotCanonical) {
		t.Errorf("CanonicalOf with a float: %v, want ErrNotCanonical", err)
	}
}
