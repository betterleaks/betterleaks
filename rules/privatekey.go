package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

const (
	privateKeyLabel = `(?i:(?:[A-Z0-9_ ]-?){0,99}PRIVATE KEY(?: BLOCK)?)-----`
	// Legacy encrypted PEM and OpenPGP can place metadata before the base64.
	// A header value can include punctuation, but cannot cross an armor fence.
	privateKeyNewline = `(?:\r\n?|\n|\\+r\\+n|\\+[rn])`
	privateKeyHeaders = `(?:[ \t]*` + privateKeyNewline + `(?:[+# \t-]*[A-Za-z][A-Za-z0-9-]*:[ \t]+(?:-{0,4}[^-\r\n])*?-{0,4}` + privateKeyNewline + `)+)?`
	// Ignore whitespace, source-string wrapping, and diff line prefixes when
	// counting payload characters. A new armor fence ends the candidate.
	privateKeyLayout = `(?:[\s"'#*]|\\+[rn]|\\\r?\n|\n-)*`
	privateKeyBody   = `(?:` + privateKeyLayout + `(?:[A-Za-z0-9+/=]|\\+/)){64,}` + privateKeyLayout
)

const (
	privateKeyTestData      = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2"
	privateKeyTestJSON      = `-----BEGIN PRIVATE KEY-----\r\n` + privateKeyTestData + `\r\n-----END PRIVATE KEY-----`
	privateKeyTestEncrypted = "-----BEGIN RSA PRIVATE KEY-----\r\nProc-Type: 4,ENCRYPTED\r\nDEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\r\n\r\n" + privateKeyTestData + "\r\n-----END RSA PRIVATE KEY-----"
	privateKeyTestDiff      = "-----BEGIN OPENSSH PRIVATE KEY-----\n-" + privateKeyTestData + "\n------END OPENSSH PRIVATE KEY-----"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "private-key",
	Confidence:  "high",
	Description: "Identified a Private Key, which may compromise cryptographic security and sensitive data encryption.",
	Regex:       `(?i:-----BEGIN )` + privateKeyLabel + privateKeyHeaders + privateKeyBody + `(?i:-----END )` + privateKeyLabel,
	Keywords:    []string{"-----begin"},
	Tests: []config.RuleTest{
		rulebuilder.Match("validate", "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDAC4AWkdwKYSd8\nKs14IReLcYgADhoXk56ZzXI=\n-----END PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDAC4AWkdwKYSd8\nKs14IReLcYgADhoXk56ZzXI=\n-----END PRIVATE KEY-----"),
		rulebuilder.Match("true positive 1", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpQIBAAKCAQEAn6/O8li+SX4m98LLYt/PKSzEmQ++ZBD7Loh9P13f4yQ92EF3\nyxR5MsXFu9PRsrYQA7/4UTPHiC4y2sAVCBg4C2yyBpUEtMQjyCESi6Y=\n-----END RSA PRIVATE KEY-----\n", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpQIBAAKCAQEAn6/O8li+SX4m98LLYt/PKSzEmQ++ZBD7Loh9P13f4yQ92EF3\nyxR5MsXFu9PRsrYQA7/4UTPHiC4y2sAVCBg4C2yyBpUEtMQjyCESi6Y=\n-----END RSA PRIVATE KEY-----"),
		rulebuilder.Match("bare secret", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQWGBGSVV4YBDAClvRnxezIRy2Yv7SFlzC0iFiRF/O/jePSw+XYhvcrTaqSYTGic\n=8xQN\n-----END PGP PRIVATE KEY BLOCK-----", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQWGBGSVV4YBDAClvRnxezIRy2Yv7SFlzC0iFiRF/O/jePSw+XYhvcrTaqSYTGic\n=8xQN\n-----END PGP PRIVATE KEY BLOCK-----"),
		rulebuilder.NoMatch("false positive 1", "-----BEGIN PRIVATE KEY-----\nanything\n-----END PRIVATE KEY-----"),
		rulebuilder.NoMatch("false positive 2", "-----BEGIN OPENSSH PRIVATE KEY----------END OPENSSH PRIVATE KEY-----"),
		rulebuilder.Match("escaped key following an orphan opener", "-----BEGIN RSA PRIVATE KEY-----\n"+privateKeyTestData+"\n"+privateKeyTestJSON, privateKeyTestJSON),
		rulebuilder.Match("encrypted PEM headers", privateKeyTestEncrypted, privateKeyTestEncrypted),
		rulebuilder.Match("removed key in a patch", "-"+privateKeyTestDiff, privateKeyTestDiff),
		rulebuilder.NoMatch("armor header alone", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nComment: "+privateKeyTestData+"\n\n-----END PGP PRIVATE KEY BLOCK-----"),
		rulebuilder.NoMatch("trailing key text without an end fence", "-----BEGIN PRIVATE KEY-----\n"+privateKeyTestData+"\nKEY-----"),
		rulebuilder.NoMatch("unrelated source between fences", "-----BEGIN PRIVATE KEY-----\nlog.info(\"hello\");\n"+privateKeyTestData+"\n-----END PRIVATE KEY-----"),
	},
})

// https://en.wikipedia.org/wiki/PKCS_12
var _ = rulebuilder.Add(config.Rule{
	ID:          "pkcs12-file",
	Confidence:  "high",
	Description: "Found a PKCS #12 file, which commonly contain bundled private keys.",
	Path:        `(?i)(?:^|\/)[^\/]+\.p(?:12|fx)$`,
	Tests: []config.RuleTest{
		{
			Name:       "bare secret",
			Input:      "",
			Attributes: map[string]string{"path": "ToDo/ToDo.UWP/ToDo.UWP_TemporaryKey.pfx"},
			Expect: []config.ExpectedFinding{
				{Secret: ""},
			},
		},
		{
			Name:       "bare secret 2",
			Input:      "",
			Attributes: map[string]string{"path": "cagw_key.P12"},
			Expect: []config.ExpectedFinding{
				{Secret: ""},
			},
		},
		{
			Name:       "bare secret 3",
			Input:      "",
			Attributes: map[string]string{"path": "security/es_certificates/opensearch/es_kibana_client.p12"},
			Expect: []config.ExpectedFinding{
				{Secret: ""},
			},
		},
		{
			Name:       "false positive 1",
			Input:      "",
			Attributes: map[string]string{"path": "doc/typenum/type.P126.html"},
			Expect:     []config.ExpectedFinding{},
		},
		{
			Name:       "false positive 2",
			Input:      "",
			Attributes: map[string]string{"path": "scripts/keeneland/syntest.p1200.sh"},
			Expect:     []config.ExpectedFinding{},
		},
	},
})
