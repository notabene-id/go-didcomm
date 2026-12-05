// Package jcs implements the JSON Canonicalization Scheme (JCS) defined in RFC 8785.
package jcs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Canonicalize transforms a JSON value into its RFC 8785 canonical form.
func Canonicalize(input []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.UseNumber()

	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("jcs: parse json: %w", err)
	}
	// Ensure no trailing non-whitespace tokens.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("jcs: trailing data after JSON value")
	}

	var buf bytes.Buffer
	if err := writeValue(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		return writeNumber(buf, val)
	case string:
		writeString(buf, val)
	case []any:
		return writeArray(buf, val)
	case map[string]any:
		return writeObject(buf, val)
	default:
		return fmt.Errorf("jcs: unsupported type %T", v)
	}
	return nil
}

func writeArray(buf *bytes.Buffer, arr []any) error {
	buf.WriteByte('[')
	for i, elem := range arr {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := writeValue(buf, elem); err != nil {
			return err
		}
	}
	buf.WriteByte(']')
	return nil
}

func writeObject(buf *bytes.Buffer, obj map[string]any) error {
	keys := slices.SortedFunc(maps.Keys(obj), func(a, b string) int {
		return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
	})

	buf.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		writeString(buf, k)
		buf.WriteByte(':')
		if err := writeValue(buf, obj[k]); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

// writeString serializes a JSON string per RFC 8785 Section 3.2.2.2.
func writeString(buf *bytes.Buffer, s string) {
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
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// writeNumber serializes a JSON number according to ECMAScript Number.toString
// (RFC 8785 Section 3.2.2.3).
func writeNumber(buf *bytes.Buffer, n json.Number) error {
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil {
		return fmt.Errorf("jcs: parse number %q: %w", n, err)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("jcs: non-finite number %q", n)
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}

	// FormatFloat with 'e' and prec -1 produces the shortest round-trip
	// decimal significand and exponent: d[.ddd]e[+-]dd.
	formatted := strconv.FormatFloat(f, 'e', -1, 64)
	mantissa, expStr, _ := strings.Cut(formatted, "e")
	exp, err := strconv.Atoi(expStr)
	if err != nil {
		return fmt.Errorf("jcs: parse exponent %q: %w", expStr, err)
	}
	digits := strings.ReplaceAll(mantissa, ".", "")

	switch {
	case exp >= 0 && exp < 21:
		writeFixedPositive(buf, digits, exp)
	case exp < 0 && exp >= -6:
		buf.WriteString("0.")
		for range -exp - 1 {
			buf.WriteByte('0')
		}
		buf.WriteString(digits)
	default:
		writeExponential(buf, digits, exp)
	}
	return nil
}

func writeFixedPositive(buf *bytes.Buffer, digits string, exp int) {
	intLen := exp + 1
	if len(digits) <= intLen {
		buf.WriteString(digits)
		for range intLen - len(digits) {
			buf.WriteByte('0')
		}
		return
	}
	buf.WriteString(digits[:intLen])
	buf.WriteByte('.')
	buf.WriteString(digits[intLen:])
}

func writeExponential(buf *bytes.Buffer, digits string, exp int) {
	buf.WriteByte(digits[0])
	if len(digits) > 1 {
		buf.WriteByte('.')
		buf.WriteString(digits[1:])
	}
	if exp >= 0 {
		fmt.Fprintf(buf, "e+%d", exp)
	} else {
		fmt.Fprintf(buf, "e%d", exp)
	}
}
