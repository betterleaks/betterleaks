package exprruntime

import (
	"encoding/base64"
	"encoding/json"
)

func base64Namespace() map[string]any {
	return map[string]any{
		"encode":     base64Encode,
		"decode":     base64Decode,
		"decodeJSON": base64DecodeJSON,
	}
}

func base64Encode(bs []byte) string { return base64.StdEncoding.EncodeToString(bs) }

func base64Decode(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

// base64DecodeJSON returns nil rather than an error so filters can probe
// arbitrary candidates; a filter error keeps the finding.
func base64DecodeJSON(s string) any {
	decoded, err := base64Decode(s)
	if err != nil {
		return nil
	}
	var value any
	if json.Unmarshal(decoded, &value) != nil {
		return nil
	}
	return value
}
