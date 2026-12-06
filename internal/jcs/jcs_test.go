package jcs

import "testing"

func TestCanonicalize_RFC8785Vectors(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "RFC 8785 section 3.2.2.3 numbers",
			in:   `{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}`,
			want: `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
		},
		{
			name: "RFC 8785 section 3.2.3 UTF-16 sorting",
			in:   "{\"\\u20ac\":\"Euro Sign\",\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\\u0080\":\"Control\",\"\U0001f600\":\"Emoji: \U0001f600\",\"\\ufb33\":\"Hebrew Letter Dalet With Dagesh\",\"\\u00f6\":\"Latin Small Letter O With Diaeresis\"}",
			want: "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001f600\":\"Emoji: \U0001f600\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
		},
		{
			name: "negative zero",
			in:   `{"a": -0, "b": -0.0, "c": 0.0}`,
			want: `{"a":0,"b":0,"c":0}`,
		},
		{
			name: "boundary exponents",
			in:   `[1e20, 1e21, 1e-6, 1e-7, 1.5e20, 1.5e21]`,
			want: `[100000000000000000000,1e+21,0.000001,1e-7,150000000000000000000,1.5e+21]`,
		},
		{
			name: "html characters not escaped",
			in:   `{"url":"https://example.com/?a=1&b=2","tag":"<script>"}`,
			want: `{"tag":"<script>","url":"https://example.com/?a=1&b=2"}`,
		},
		{
			name: "control chars lowercase hex",
			in:   `{"c":"\u0000\u0008\u0009\u000a\u000c\u000d\u001f"}`,
			want: `{"c":"\u0000\b\t\n\f\r\u001f"}`,
		},
		{
			name: "negative numbers and prefix keys",
			in:   `{"ab":[-1,-1.5,-1e21,-1e-7],"a":2}`,
			want: `{"a":2,"ab":[-1,-1.5,-1e+21,-1e-7]}`,
		},
		{
			name: "valid surrogate pair",
			in:   `{"emoji":"\uD83D\uDE00"}`,
			want: "{\"emoji\":\"\U0001f600\"}",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Canonicalize([]byte(tt.in))
			if err != nil {
				t.Fatalf("Canonicalize failed: %v", err)
			}
			if string(got) != tt.want {
				t.Fatalf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestCanonicalize_Errors(t *testing.T) {
	tests := []string{
		``,
		`{invalid`,
		`{"a":1} {"b":2}`,
		`1e309`,
		`{"a":1,"a":2}`,
		`{"outer":{"k":1,"k":2}}`,
		`{"s":"\uD800"}`,
		`{"s":"\uD800\u0041"}`,
		`{"s":"\uDC00"}`,
		"{\"s\":\"\xff\"}",
	}
	for _, in := range tests {
		if _, err := Canonicalize([]byte(in)); err == nil {
			t.Errorf("expected error for %q", in)
		}
	}
}
