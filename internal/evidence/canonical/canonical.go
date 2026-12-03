// Package canonical renders the canonical form of ADR 0017 D10: the JCS
// form of RFC 8785 on the integer-only subset. A leaf package: the formal
// model (internal/verify) and the evidence (internal/evidence) both use it.
package canonical

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// ErrNotCanonical: a value outside the subset of D10 (ADR 0017): a float, an
// integer outside ±(2^53 - 1), a string that is not UTF-8, a duplicate key,
// a type outside JSON. Never a silent rendering.
var ErrNotCanonical = errors.New("canonical: value outside the canonical subset")

// maxSafe is 2^53 - 1, the largest integer every JSON reader keeps exact.
const maxSafe = 1<<53 - 1

// maxDepth bounds the nesting of a canonicalized value.
const maxDepth = 64

var integerRe = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,15})$`)

func notCanonical(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrNotCanonical, fmt.Sprintf(format, a...))
}

// Canonical renders a generic JSON value (nil, bool, string, a Go integer or
// a json.Number in the safe range, map[string]any, []any) in the canonical
// form of D10: on this subset, the JCS form of RFC 8785.
func Canonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := write(&buf, v, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalJSON decodes one JSON value strictly (UTF-8, no duplicate key,
// nothing after it) and renders it with Canonical.
func CanonicalJSON(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, notCanonical("input is not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, notCanonical("more than one JSON value")
	}
	return Canonical(v)
}

// CanonicalOf renders a Go value through its JSON encoding.
func CanonicalOf(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, notCanonical("encoding: %v", err)
	}
	return CanonicalJSON(raw)
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxDepth {
		return nil, notCanonical("nesting over %d", maxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, notCanonical("decoding: %v", err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, notCanonical("decoding: %v", err)
				}
				k, ok := kt.(string)
				if !ok {
					return nil, notCanonical("object key")
				}
				if _, dup := obj[k]; dup {
					return nil, notCanonical("duplicate key")
				}
				if obj[k], err = decodeValue(dec, depth+1); err != nil {
					return nil, err
				}
			}
			if _, err := dec.Token(); err != nil {
				return nil, notCanonical("decoding: %v", err)
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				e, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, e)
			}
			if _, err := dec.Token(); err != nil {
				return nil, notCanonical("decoding: %v", err)
			}
			return arr, nil
		}
		return nil, notCanonical("delimiter")
	default:
		return t, nil
	}
}

func write(buf *bytes.Buffer, v any, depth int) error {
	if depth > maxDepth {
		return notCanonical("nesting over %d", maxDepth)
	}
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		buf.WriteString(strconv.FormatBool(x))
	case string:
		return writeString(buf, x)
	case json.Number:
		s := x.String()
		if !integerRe.MatchString(s) {
			return notCanonical("number %q is not an integer", s)
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return notCanonical("integer %q", s)
		}
		return writeInt(buf, n)
	case int:
		return writeInt(buf, int64(x))
	case int8:
		return writeInt(buf, int64(x))
	case int16:
		return writeInt(buf, int64(x))
	case int32:
		return writeInt(buf, int64(x))
	case int64:
		return writeInt(buf, x)
	case uint8:
		return writeInt(buf, int64(x))
	case uint16:
		return writeInt(buf, int64(x))
	case uint32:
		return writeInt(buf, int64(x))
	case uint:
		if x > maxSafe {
			return notCanonical("integer out of range")
		}
		return writeInt(buf, int64(x))
	case uint64:
		if x > maxSafe {
			return notCanonical("integer out of range")
		}
		return writeInt(buf, int64(x))
	case []any:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := write(buf, e, depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			if !utf8.ValidString(k) {
				return notCanonical("key is not UTF-8")
			}
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b string) int { return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b))) })
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := write(buf, x[k], depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return notCanonical("type %T", v)
	}
	return nil
}

func writeInt(buf *bytes.Buffer, n int64) error {
	if n > maxSafe || n < -maxSafe {
		return notCanonical("integer out of range")
	}
	buf.WriteString(strconv.FormatInt(n, 10))
	return nil
}

// writeString escapes as ECMAScript JSON.stringify (RFC 8785, 3.2.2.2).
func writeString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return notCanonical("string is not UTF-8")
	}
	const hex = "0123456789abcdef"
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hex[r>>4])
				buf.WriteByte(hex[r&0xf])
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}
