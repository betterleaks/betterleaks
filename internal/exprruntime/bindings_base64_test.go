package exprruntime

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBase64DecodeJSON(t *testing.T) {
	encode := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, tt := range []struct {
		name  string
		input string
		want  any
	}{
		{name: "object", input: encode(`{"k":"a?b>","n":"key","id":1}`), want: map[string]any{"k": "a?b>", "n": "key", "id": float64(1)}},
		{name: "array", input: encode(`[1,"a"]`), want: []any{float64(1), "a"}},
		{name: "string", input: encode(`"k"`), want: "k"},
		{name: "number", input: encode(`42`), want: float64(42)},
		{name: "null", input: encode(`null`)},
		{name: "invalid json", input: encode(`{"k":"`)},
		{name: "unpadded", input: base64.RawStdEncoding.EncodeToString([]byte(`{"k":1}`))},
		{name: "url-safe", input: "eyJrIjoi_-8ifQ=="},
		{name: "not base64", input: "not base64!"},
		{name: "empty", input: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, base64DecodeJSON(tt.input))
		})
	}
}

func TestBase64DecodeJSONFilter(t *testing.T) {
	env, err := New(nil)
	require.NoError(t, err)
	prg, err := env.CompileFilter(`
let payload = base64.decodeJSON(finding.secret);
type(payload) != "map" || !all(["k", "n", "id"], { # in payload })`, nil)
	require.NoError(t, err)
	encode := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for secret, filtered := range map[string]bool{
		encode(`{"k":"x","n":"key","id":1}`): false,
		encode(`{"k":"x","t":"y","c":5}`):    true,
		encode(`"k n id"`):                   true,
		"eyJrIjoiVD5v/4tg6Y4jWlMO9JZWDOcGzfjsqrpsPDZAdrxGBG81lHSYzNJ7pLcF6ubf1SxQeYd0TW": true,
	} {
		got, err := env.EvalFilter(prg, map[string]any{"secret": secret, "captures": map[string]any{}}, nil)
		require.NoError(t, err)
		require.Equal(t, filtered, got, secret)
	}
}
