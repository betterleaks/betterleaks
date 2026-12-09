package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "upstash-redis-rest-url.1",
	Confidence:  "high",
	Description: "Upstash Redis REST URL, used as a component of the Upstash REST-token composite rule.",
	Regex:       rulebuilder.Token(`(?i)https://[a-z0-9][a-z0-9-]{2,63}\.upstash\.io`),
	Keywords:    []string{"upstash.io"},
	SkipReport:  true,
	FilterExpr:  `lower(finding.secret) endsWith "-vector.upstash.io"`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("true positive 1", "UPSTASH_REDIS_REST_URL=https://steady-cobra-12345.upstash.io", "https://steady-cobra-12345.upstash.io"),
		rulebuilder.NoMatchComponent("false positive 1", "UPSTASH_REDIS_REST_URL=https://example.com"),
		rulebuilder.NoMatchComponent("false positive 2", "UPSTASH_REDIS_REST_URL=http://steady-cobra-12345.upstash.io"),
		rulebuilder.NoMatchComponent("Vector URL", "UPSTASH_VECTOR_REST_URL=https://fresh-pika-12345-us1-vector.upstash.io"),
	},
})

const (
	upstashUUID             = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`
	upstashDeveloperPair    = `[a-z0-9_+%.-]+@[a-z0-9-]+(?:[.][a-z0-9-]+)+:` + upstashUUID
	upstashDeveloperEncoded = `(?:[a-z0-9+/]{4}){14,100}(?:[a-z0-9+/]{2}==|[a-z0-9+/]{3}=)?`
	upstashDeveloperURL     = `\bhttps://api\.upstash\.com(?:[/\s'"\x60?#]|$)`
	upstashDeveloperBasic   = `\b(?:(` + upstashDeveloperPair + `)|basic[ \t]+(` + upstashDeveloperEncoded + `))(?:[\s'"\x60,;)}\]]|$)`
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "upstash-developer-api-key.1",
	Confidence:  "high",
	Description: "Upstash Developer API key, which may grant management access to Upstash services.",
	// For inline credentials, the API URL provides the provider context. The
	// literal pair looks the same in curl and in code that encodes it at runtime.
	Regex: rulebuilder.Assignment([]string{`upstash[_. -](?:developer[_. -])?api[_. -](?:key|token)`},
		`(?i)(?:`+upstashDeveloperPair+`|`+upstashDeveloperEncoded+`)`) +
		`|(?i:` + upstashDeveloperURL + `[\s\S]{0,300}?` + upstashDeveloperBasic + `)` +
		`|(?i:` + upstashDeveloperBasic + `[\s\S]{0,300}?` + upstashDeveloperURL + `)`,
	Keywords: []string{"upstash"},
	// Basic auth is generic. Require Upstash context in the regex and check
	// that a Basic credential contains an email and a UUID.
	FilterExpr: `let secret = finding.secret;
let decoded = secret contains ":" ? secret : fromBase64(secret);
!(decoded matches '(?i)^` + upstashDeveloperPair + `$') || entropy(split(decoded, ":")[1]) < 3.0`,
	ValidateExpr: `let secret = finding.secret;
let auth = secret contains ":" ? base64.encode(bytes(secret)) : secret;
let r = http.get("https://api.upstash.com/v2/teams", {
  "Authorization": "Basic " + auth,
  "Accept": "application/json"
}); ` + upstashValidationResult,
	Tests: []config.RuleTest{
		rulebuilder.NoMatch("API key without email", `UPSTASH_API_KEY=2e91347b-eccc-48fb-93e3-478c321c9886`),
		rulebuilder.Match("combined assignment", `UPSTASH_DEVELOPER_API_KEY="`+upstashDeveloperFixture+`"`, upstashDeveloperFixture),
		rulebuilder.Match("curl basic auth", `curl https://api.upstash.com/v2/teams -u "`+upstashDeveloperFixture+`"`, upstashDeveloperFixture),
		rulebuilder.Match("curl auth before URL", `curl --user='`+upstashDeveloperFixture+`' https://api.upstash.com/v2/teams`, upstashDeveloperFixture),
		rulebuilder.Match("JavaScript base64 encoding", `fetch("https://api.upstash.com/v2/teams", {headers: {Authorization: "Basic " + btoa("`+upstashDeveloperFixture+`")}})`, upstashDeveloperFixture),
		rulebuilder.Match("Python base64 encoding", `requests.get("https://api.upstash.com/v2/teams", headers={"Authorization": "Basic " + base64.b64encode(b"`+upstashDeveloperFixture+`").decode()})`, upstashDeveloperFixture),
		rulebuilder.Match("encoded Basic header", `curl https://api.upstash.com/v2/teams -H 'Authorization: Basic `+upstashDeveloperEncodedFixture+`'`, upstashDeveloperEncodedFixture),
		rulebuilder.Match("encoded assignment", `UPSTASH_DEVELOPER_API_KEY="`+upstashDeveloperEncodedFixture+`"`, upstashDeveloperEncodedFixture),
		rulebuilder.NoMatch("missing required Base64 padding", `curl https://api.upstash.com/v2/teams -H 'Authorization: Basic `+upstashDeveloperEncodedFixture[:len(upstashDeveloperEncodedFixture)-2]+`'`),
		rulebuilder.NoMatch("malformed Base64 padding", `UPSTASH_DEVELOPER_API_KEY="`+upstashDeveloperEncodedFixture[:len(upstashDeveloperEncodedFixture)-1]+`"`),
		rulebuilder.NoMatch("placeholder API key", `UPSTASH_DEVELOPER_API_KEY="dev@example.com:00000000-0000-0000-0000-000000000000"`),
		rulebuilder.NoMatch("standalone email", `UPSTASH_EMAIL=dev@example.com`),
		rulebuilder.NoMatch("unrelated UUID", `API_KEY="2e91347b-eccc-48fb-93e3-478c321c9886"`),
		rulebuilder.NoMatch("unrelated Basic header", `curl https://example.com/v2/teams -H 'Authorization: Basic `+upstashDeveloperEncodedFixture+`'`),
		rulebuilder.NoMatch("untrusted hostname suffix", `curl https://api.upstash.com.example.com/v2/teams -u "`+upstashDeveloperFixture+`"`),
		rulebuilder.NoMatch("encoded value with a non-UUID password", `curl https://api.upstash.com/v2/teams -H 'Authorization: Basic ZGV2QGV4YW1wbGUuY29tOm5vdC1hbi11cHN0YXNoLWRldmVsb3Blci1hcGkta2V5'`),
	},
})

const upstashDeveloperFixture = "dev@example.com:2e91347b-eccc-48fb-93e3-478c321c9886"
const upstashDeveloperEncodedFixture = "ZGV2QGV4YW1wbGUuY29tOjJlOTEzNDdiLWVjY2MtNDhmYi05M2UzLTQ3OGMzMjFjOTg4Ng=="

const upstashVectorURL = "https://fresh-pika-12345-us1-vector.upstash.io"

var _ = rulebuilder.Add(config.Rule{
	ID:          "upstash-vector-rest-url.1",
	Confidence:  "high",
	Description: "Upstash Vector index URL used to validate Vector REST tokens.",
	Regex:       `(?i)\b(https://[a-z0-9](?:[a-z0-9-]{0,54}[a-z0-9])?-vector\.upstash\.io|https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.vector\.upstash\.io)(?:[/?#\s'"\x60,;)}\]]|$)`,
	Keywords:    []string{"upstash.io"},
	SkipReport:  true,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("hyphenated hostname", "url: '"+upstashVectorURL+"/'", upstashVectorURL),
		rulebuilder.MatchComponent("vector subdomain", `url: "https://index.vector.upstash.io"`, "https://index.vector.upstash.io"),
		rulebuilder.NoMatchComponent("untrusted hostname suffix", upstashVectorURL+".example.com"),
		rulebuilder.NoMatchComponent("untrusted userinfo", upstashVectorURL+"@example.com"),
		rulebuilder.NoMatchComponent("non-TLS URL", "http://fresh-pika-12345-us1-vector.upstash.io"),
	},
})

const (
	upstashVectorAdminFixture = "ABQFMGZyZXNoLXBpa2EtMTIzNDUtdXMxYWRtaW5Oek5tTVRkak1HWXROemRsWXkwMFptUXlMVGs1TkRVdE9EZzVPRGxqTXpCa01qUm0"
	upstashVectorReadFixture  = "ABQIMGZyZXNoLXBpa2EtMTIzNDUtdXMxcmVhZG9ubHlOakl3WkRBME16TXRNV0pqTUMwMFlUQTBMV0ZtTkRndFpURTVaREkzTUdGbFlXSXg"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "upstash-vector-rest-token.1",
	Confidence:  "high",
	Description: "Upstash Vector REST token, which may grant read-only or full access to a Vector index.",
	// The decoded payload starts with [index name length: 2 bytes][role length][password length].
	// In Base64, the first three characters encode the variable name length,
	// F or I encodes the role length (5 for admin, 8 for readonly), and M[A-H]
	// encodes the 48-byte password length plus the first bits of the index name.
	// The regex bounds the encoded payload without checking the declared lengths.
	Regex:    rulebuilder.Token(`A[A-D][AEIMQUYcgkosw048][FI]M[A-H][A-Za-z0-9+/_-]{74,161}={0,2}`),
	Keywords: []string{"upstash"},
	Components: []config.Component{
		{RuleID: "upstash-vector-rest-url.1", Within: "5L", Optional: true},
	},
	ValidateExpr: `let endpoint = components["upstash-vector-rest-url.1"]?.secret ?? "";
endpoint == "" ? {"result": "unknown", "reason": "Missing Vector index URL"} : (
  let r = http.get(endpoint + "/info", {
    "Authorization": "Bearer " + finding.secret,
    "Accept": "application/json"
  }); r.status == 200 && r.json?.result != nil ? {"result": "valid"} :
      r.status == 401 || (r.status == 403 && r.json?.error == "Unauthorized: invalid name or password") ?
        {"result": "invalid", "reason": "Unauthorized"} : validate.unknown(r))`,
	FilterExpr: rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		upstashVectorTest("environment variables", "UPSTASH_VECTOR_REST_URL="+upstashVectorURL+"\nUPSTASH_VECTOR_REST_TOKEN="+upstashVectorAdminFixture, upstashVectorAdminFixture),
		upstashVectorTest("Python index constructor", `Index(url="`+upstashVectorURL+`", token="`+upstashVectorReadFixture+`")`, upstashVectorReadFixture),
		upstashVectorTest("TypeScript index constructor", "new Index({\n  url: '"+upstashVectorURL+"',\n  token: '"+upstashVectorAdminFixture+"',\n})", upstashVectorAdminFixture),
		upstashVectorTest("PHP index constructor", "new Index(\n  url: '"+upstashVectorURL+"',\n  token: '"+upstashVectorReadFixture+"',\n);", upstashVectorReadFixture),
		rulebuilder.Match("token without a URL", "UPSTASH_VECTOR_REST_TOKEN="+upstashVectorAdminFixture, upstashVectorAdminFixture),
		rulebuilder.NoMatch("unrelated token", `token="ABQFMGZyZXNoLXBpa2EtMTIzNDUtdXMx"`),
	},
})

func upstashVectorTest(name, input, secret string) config.RuleTest {
	test := rulebuilder.Match(name, input, secret)
	test.Expect[0].ComponentSets = []map[string]string{{"upstash-vector-rest-url.1": upstashVectorURL}}
	return test
}

const upstashBoxFixture = "box_fe7e3fa7e203b53c53845e8beba8eb87d70f2a1f1dc9067c96a24db39219b843"

var _ = rulebuilder.Add(config.Rule{
	ID:          "upstash-box-api-key.1",
	Confidence:  "high",
	Description: "Upstash Box API key, which may allow access to cloud sandboxes.",
	Regex:       rulebuilder.Token(`box_[0-9a-f]{64}`),
	Keywords:    []string{"box_"},
	ValidateExpr: `let r = http.get("https://us-east-1.box.upstash.com/v2/box", {
  "X-Box-Api-Key": finding.secret,
  "Accept": "application/json"
}); ` + upstashValidationResult,
	FilterExpr: rulebuilder.MinEntropy(3.0),
	Tests: []config.RuleTest{
		rulebuilder.Match("shell export", "export UPSTASH_BOX_API_KEY="+upstashBoxFixture, upstashBoxFixture),
		rulebuilder.Match("TypeScript Box config", `Box.create({ apiKey: "`+upstashBoxFixture+`", runtime: "node" })`, upstashBoxFixture),
		rulebuilder.Match("Python Box config", `Box.create(api_key="`+upstashBoxFixture+`", runtime="node")`, upstashBoxFixture),
		rulebuilder.NoMatch("wrong length", "UPSTASH_BOX_API_KEY="+upstashBoxFixture+"a"),
	},
})

const upstashBlobFixture = "AgAkADAMYmE2ZDU0ZDAtNmNlZC00NzQxLThhMWEtNjY1NmI5YjE4NDI2WTJNNE1EWTRNV1F0T1dNMk1pMDBNemcxTFdFMVl6RXRaamd5TkdSaE1HSmpZamMzN2RlMmYzZTJjMjYw"

var _ = rulebuilder.Add(config.Rule{
	ID:          "upstash-blob-token.1",
	Confidence:  "high",
	Description: "Upstash Blob bucket token, which may grant access to a Blob bucket.",
	// AgAkADAM encodes only the six-byte header. The observed format adds
	// a 36-byte bucket UUID, 48-byte password, and 12-byte DNS label:
	// 102 bytes total, encoded as 136 Base64 characters without padding.
	Regex:    rulebuilder.Token(`AgAkADAM[A-Za-z0-9+/_-]{128}`),
	Keywords: []string{"agakadam"},
	// Authentication precedes JSON parsing. A malformed body cannot produce
	// a signed URL or mint bucket credentials.
	ValidateExpr: `let r = http.post("https://blob.upstash.io/v1/presign", {
  "Authorization": "Bearer " + finding.secret,
  "Content-Type": "application/json"
}, "{"); r.status == 400 && r.json?.error == "body must be JSON" ? {"result": "valid"} :
  r.status == 401 ? {"result": "invalid", "reason": "Unauthorized"} : validate.unknown(r)`,
	Tests: []config.RuleTest{
		rulebuilder.Match("environment variable", "UPSTASH_BLOB_TOKEN="+upstashBlobFixture, upstashBlobFixture),
		rulebuilder.Match("standalone token", upstashBlobFixture, upstashBlobFixture),
		rulebuilder.Match("TypeScript bucket constructor", "import { Bucket } from '@upstash/blob'\nnew Bucket({ token: '"+upstashBlobFixture+"' })", upstashBlobFixture),
		rulebuilder.Match("Go bucket constructor", "import blob \"github.com/upstash/blob-go\"\nblob.NewBucket(\""+upstashBlobFixture+"\")", upstashBlobFixture),
		rulebuilder.Match("HTTP bearer header", `curl -H "Authorization: Bearer `+upstashBlobFixture+`" https://blob.upstash.io/v1/credentials`, upstashBlobFixture),
		rulebuilder.NoMatch("wrong header", "UPSTASH_BLOB_TOKEN=AAAAAAAA"+upstashBlobFixture[8:]),
		rulebuilder.NoMatch("wrong length", "UPSTASH_BLOB_TOKEN="+upstashBlobFixture[:len(upstashBlobFixture)-1]),
		rulebuilder.NoMatch("unexpected padding", "UPSTASH_BLOB_TOKEN="+upstashBlobFixture+"="),
	},
})

const upstashQstashFixture = "eyJVc2VySUQiOiIxMjM0NTY3OC05MDEyLTQ1NjctODkwMS0yMzQ1Njc4OTAxMjMiLCJQYXNzd29yZCI6IjJiNGJmODM2YjQxZGVkZTYyMzZiYzk2MjYzNzk4MDAwIn0="
const upstashQstashReadFixture = "eyJVc2VySUQiOiIxMjM0NTY3OC05MDEyLTQ1NjctODkwMS0yMzQ1Njc4OTAxMjMiLCJQYXNzd29yZCI6IjJiNGJmODM2YjQxZGVkZTYyMzZiYzk2MjYzNzk4MDAwIiwiVHlwZSI6InJlYWRfb25seSJ9"

var _ = rulebuilder.Add(config.Rule{
	ID:          "upstash-qstash-token.1",
	Confidence:  "high",
	Description: "Upstash QStash bearer token, used by QStash and Workflow clients.",
	// QStash Base64-encodes {"UserID":"<UUID>","Password":"<32 hex chars>"}.
	// Read-only tokens append a "Type":"read_only" field.
	Regex:    rulebuilder.Token(`eyJVc2VySUQiOi[IJ][A-Za-z0-9_-]{112}(?:=?|[A-Za-z0-9_-]{25})`),
	Keywords: []string{"upstash", "qstash"},
	ValidateExpr: `let headers = {"Authorization": "Bearer " + finding.secret, "Accept": "application/json"};
let r = http.get("https://qstash.upstash.io/v2/schedules", headers);
let wrongRegion = r.status == 404 && (r.body contains "not found in this region");
r.status == 200 || wrongRegion ? {"result": "valid"} :
r.status == 401 ? {"result": "invalid", "reason": "Unauthorized"} : validate.unknown(r)`,
	Tests: []config.RuleTest{
		rulebuilder.Match("Workflow client", "import { Client } from '@upstash/workflow'\nnew Client({ token: '"+upstashQstashFixture+"' })", upstashQstashFixture),
		rulebuilder.Match("curl bearer token", `curl -X POST 'https://qstash-eu-central-1.upstash.io/v2/trigger/https://example.com/workflow' -H 'Authorization: Bearer `+upstashQstashReadFixture+`'`, upstashQstashReadFixture),
		rulebuilder.Match("Python bearer token", `requests.post("https://qstash.upstash.io/v2/publish/https://example.com", headers={"Authorization": "Bearer `+upstashQstashFixture[:len(upstashQstashFixture)-1]+`"})`, upstashQstashFixture[:len(upstashQstashFixture)-1]),
		rulebuilder.Match("Go bearer token", `req, err := http.NewRequest("POST", "https://qstash.upstash.io/v2/publish/https://example.com", nil)`+"\n"+`req.Header.Set("Authorization", "Bearer `+upstashQstashFixture+`")`, upstashQstashFixture),
		rulebuilder.NoMatch("no provider context", `headers={"Authorization": "Bearer `+upstashQstashFixture+`"}`),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "upstash-qstash-signing-key.1",
	Confidence:  "high",
	Description: "Upstash QStash current or next signing key, used to verify messages and Workflow requests.",
	Regex:       rulebuilder.Token(`sig_[A-Za-z0-9]{27,28}`),
	Keywords:    []string{"upstash", "qstash"},
	FilterExpr:  rulebuilder.MinEntropy(3.5),
	Tests: []config.RuleTest{
		rulebuilder.Match("current environment variable", "QSTASH_CURRENT_SIGNING_KEY=sig_6JKC29rJrpvRYu33FEV75gHuxmLQ", "sig_6JKC29rJrpvRYu33FEV75gHuxmLQ"),
		rulebuilder.Match("next environment variable", "QSTASH_NEXT_SIGNING_KEY=sig_4PpH7KbSHtreYRaM693gTYHCbgL", "sig_4PpH7KbSHtreYRaM693gTYHCbgL"),
		rulebuilder.Match("current SDK receiver key", "import { Receiver } from '@upstash/qstash'\nnew Receiver({ currentSigningKey: 'sig_6JKC29rJrpvRYu33FEV75gHuxmLQ' })", "sig_6JKC29rJrpvRYu33FEV75gHuxmLQ"),
		rulebuilder.Match("next SDK receiver key", "import { Receiver } from '@upstash/qstash'\nnew Receiver({ nextSigningKey: 'sig_4PpH7KbSHtreYRaM693gTYHCbgL' })", "sig_4PpH7KbSHtreYRaM693gTYHCbgL"),
		rulebuilder.Match("Upstash context only", "# Upstash\nsig_4PpH7KbSHtreYRaM693gTYHCbgL", "sig_4PpH7KbSHtreYRaM693gTYHCbgL"),
		rulebuilder.NoMatch("no provider context", "sig_4PpH7KbSHtreYRaM693gTYHCbgL"),
		rulebuilder.NoMatch("short signing key", "# Upstash QStash\nsig_4PpH7KbSHtreYRaM693gTYHCbg"),
	},
})

const upstashValidationResult = `r.status == 200 && type(r.json) == "array" ? {"result": "valid"} :
  r.status == 401 ? {"result": "invalid", "reason": "Unauthorized"} : validate.unknown(r)`

// The URL component is restricted to an HTTPS hostname under upstash.io,
// preventing arbitrary-host validation while supporting per-database URLs.
var _ = rulebuilder.Add(config.Rule{
	ID:          "upstash-redis-rest-token.1",
	Confidence:  "high",
	Description: "Upstash Redis REST token, which may grant read-only or full access to an Upstash database.",
	Regex: rulebuilder.ScopedAssignment(
		[]string{"upstash"}, []string{"upstash"}, []string{"token", "rest_token", "redis_rest_token"},
		`(?:[A-Za-z0-9]{32,48}|AYNgAS[A-Za-z0-9+/_-]{26,90}={0,2})|[A-Za-z0-9_\-]{58,100}`,
	),
	Keywords: []string{"upstash"},
	Components: []config.Component{
		{RuleID: "upstash-redis-rest-url.1", Within: "5L"},
	},
	ValidateExpr: `let endpoint = (components["upstash-redis-rest-url.1"]?.secret ?? "");
let r = http.get(endpoint + "/ping", {
  "Authorization": "Bearer " + finding["secret"],
  "Accept": "application/json"
}); r.status == 200 && (r.body contains "PONG") ? {
  "result": "valid"
} : r.status == 401 ? {
  "result": "invalid",
  "reason": "Unauthorized"
} : validate.unknown(r)`,
	FilterExpr: rulebuilder.InScopeFilter([]string{"upstash"}, []string{"token", "rest_token", "redis_rest_token"}, rulebuilder.MinEntropy(3.5)),
	Tests: []config.RuleTest{
		{
			Name:  "true positive 1",
			Input: "UPSTASH_REDIS_REST_TOKEN=RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s575k\nUPSTASH_REDIS_REST_URL=https://steady-cobra-12345.upstash.io",
			Expect: []config.ExpectedFinding{
				{Secret: "RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s575k", ComponentSets: []map[string]string{{"upstash-redis-rest-url.1": "https://steady-cobra-12345.upstash.io"}}},
			},
		},
		{
			Name:  "true positive 2",
			Input: "upstash redis token: \"AYNgASKfnhAi4kP3Npo8Vkl2bZb+T76pjPL6pF2Kxefvfi=\"\nUPSTASH_REDIS_REST_URL=https://steady-cobra-12345.upstash.io",
			Expect: []config.ExpectedFinding{
				{Secret: "AYNgASKfnhAi4kP3Npo8Vkl2bZb+T76pjPL6pF2Kxefvfi=", ComponentSets: []map[string]string{{"upstash-redis-rest-url.1": "https://steady-cobra-12345.upstash.io"}}},
			},
		},
		rulebuilder.NoMatch("false positive 1", "REDIS_REST_TOKEN=RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA7z7s575k"),
		rulebuilder.NoMatch("false positive 2", "UPSTASH_REDIS_REST_TOKEN=short"),
		rulebuilder.NoMatch("false positive 3", "UPSTASH_REDIS_REST_TOKEN=0000000000000000000000000000000000000000"),
		rulebuilder.NoMatch("Vector token and URL", "UPSTASH_VECTOR_REST_URL="+upstashVectorURL+"\nUPSTASH_VECTOR_REST_TOKEN="+upstashVectorAdminFixture[:96]+"\n"+upstashVectorAdminFixture[96:]),
		config.RuleTest{Name: "upstash-redis-rest-token.2 shape 1", Input: "upstash = \"PAPI99dElFjmZUGsPpNQafnO4JE9ObJfMtYvw6W1S-2eUuOwBk5KRJu9ZsrT0eNediRjYa9WTpP0rP9bueQqgnv0pNS-\"\nendpoint = \"https://MlgBT5EeN2V4ZEDpa8.upstash.io\"", Expect: []config.ExpectedFinding{{Secret: "PAPI99dElFjmZUGsPpNQafnO4JE9ObJfMtYvw6W1S-2eUuOwBk5KRJu9ZsrT0eNediRjYa9WTpP0rP9bueQqgnv0pNS-", ComponentSets: []map[string]string{{"upstash-redis-rest-url.1": "https://MlgBT5EeN2V4ZEDpa8.upstash.io"}}}}},
	},
})
