package generic

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(genericPassword())

const codeFilePathPattern = `(?i)\.(?:c|cc|cpp|cxx|h|hh|hpp|cs|dart|dfm|dpk|ex|exs|fs|fsx|go|gemspec|groovy|isl|iss|java|js|jsx|mjs|cjs|kt|kts|lua|m|mm|pas|php|pl|pm|py|pyw|r|rake|rb|rs|scala|sql|swift|tf|tfvars|ts|tsx|vb|vue)(?:\.(?:example|sample|template))?$`

const incFilePathPattern = `(?i)\.inc(?:\.(?:example|sample|template))?$`

// Delphi/Pascal type names used in unquoted single-line declarations (e.g. "Password: WideString;").
// Language-agnostic types (string, integer, boolean, object, etc.) are already filtered globally.
const pascalTypeName = `(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:WideString|AnsiString|ShortString|UnicodeString|UTF8String|RawByteString|OpenString|PChar|PAnsiChar|PWideChar|PUTF8Char|OleVariant|Variant|TBytes|TStrings|TStringList|TCaption|TEdit|TObject|Cardinal|LongInt|SmallInt|ShortInt|Int64|UInt64|NativeInt|NativeUInt|LongWord|DWord|Byte|Word|Pointer|Char|AnsiChar|WideChar|TDateTime)`

// Trailing tokens allowed on the same line after a single-line Pascal type declaration in .inc files.
const pascalLineTailPattern = `^[ \t]*(?://.*|\{.*|\(\*.*)?\r?$`

// Context markers that identify a .inc fragment as Pascal/Delphi source rather than a generic include/config file.
const pascalContextPatterns = `[
  // Pascal/Delphi compiler directives (excluding template variables like Smarty {$var}).
  ` + "`" + `\{\$(?:[A-Za-z][+-]|(?i:else|endif|ifend|endregion)|(?i:ifdef|ifndef|ifopt|if|elseif|define|undef|include|i|mode|modeswitch|warn|hint|message|region|apptype|scopedenums|minenumsize|align|packrecords|resource|r|link|l|description|optimization)[ \t]+[^}\r\n]+)\}` + "`" + `,
  // Pascal unit/section headers and block delimiters.
  ` + "`" + `(?im)^[ \t]*unit[ \t]+[A-Za-z_][A-Za-z0-9_.]*[ \t]*;` + "`" + `,
  ` + "`" + `(?im)^[ \t]*uses[ \t]+[A-Za-z_][A-Za-z0-9_.]*[ \t]*[,;]` + "`" + `,
  ` + "`" + `(?im)^[ \t]*(?:interface|implementation|initialization|finalization|resourcestring|begin|end[;.])[ \t]*(?://.*|\{.*|\(\*.*)?\r?$` + "`" + `,
  // Pascal routine, property, and structured type declarations.
  ` + "`" + `(?im)^[ \t]*(?:class[ \t]+)?(?:procedure|constructor|destructor)[ \t]+[A-Za-z_][A-Za-z0-9_.]*` + "`" + `,
  ` + "`" + `(?im)^[ \t]*(?:class[ \t]+)?function[ \t]+[A-Za-z_][A-Za-z0-9_.]*(?:\([^){}]*\))?[ \t]*:[ \t]*[A-Za-z_]` + "`" + `,
  ` + "`" + `(?m)^[ \t]*[TI][A-Z][A-Za-z0-9_]*[ \t]*=[ \t]*(?i:(?:packed[ \t]+)?(?:class|record|interface|object))\b` + "`" + `,
  ` + "`" + `(?im)^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*(?:packed[ \t]+(?:record|object)|(?:class|interface)[ \t]*\([A-Za-z_][A-Za-z0-9_., \t]*\))` + "`" + `,
  ` + "`" + `(?im)^[ \t]*property[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*:` + "`" + `
]`

func genericPassword() config.Rule {
	quotedPassword := `"((?:\\.|[^"\\\r\n]){5,250})"`
	// Newline/container padding is only for quoted literals. Applying it to
	// unquoted values would turn YAML child fields into passwords.
	passwordLiteral := structuredValuePrefix + `(?:` + quotedPassword + `|'((?:\\.|[^'\\\r\n]){5,250})'|\x60((?:\\.|[^\x60\\\r\n]){5,250})\x60)|[ \t]{0,5}([^:=\s'"\x60,;][^\s'"\x60,;]{4,249})`
	passwordAssignmentRegex := `(?:passw(?:or)?d|psw|[_.-]pw)\b[ \t'"\\]{0,3}(?:(?:=>|:=|=|:)(?:` + passwordLiteral + `)|,` + jsonRecordValue + quotedPassword + `)(?:[ \t]*[,;)}\]\r\n]|[ \t]+(?:#|//|/\*|--)|[ \t]*$|\\[nr])`
	// Require an opening tag as well as a closing tag, so URLs ending in
	// "password>" cannot lend context to HTML link text.
	// Allow one padding line break on each side of CDATA. Without a line break,
	// spaces remain part of the literal, preserving existing inline passwords.
	cdataPadding := `(?:[ \t]*\r?\n[ \t]*)?`
	xmlPasswordRegex := `<[\w.:-]{0,64}(?:passw(?:or)?d|psw|[_.-]pw)\b` + xmlOpeningTagEnd + structuredValuePrefix + `(?:<!\[CDATA\[` + cdataPadding + `([^\r\n]{5,250}?)` + cdataPadding + `\]\]>|([^<\r\n]{5,250}?))` + jsonRecordSpace + xmlClosingTag
	authArgumentRegex := `\b(?:login|log_in|authenticate)\b[ \t]*\([ \t]*[^,()\r\n]{1,250}[ \t]*,[ \t]*(?:"((?:\\.|[^"\\\r\n]){4,250})"|'((?:\\.|[^'\\\r\n]){4,250})'|\x60((?:\\.|[^\x60\\\r\n]){4,250})\x60)[ \t]*\)`
	metadataField := structuredFieldPattern(`type|returnType|asyncCallableType|shape|c2jName|name|description|documentation|title|ref|reference|id|guid|version|format|pattern|allowedPattern`)
	// Start at the assignment, so JSON-like password text and CDATA remain literals.
	metadataPrefix := `(?i)^(?:(?:passw(?:or)?d|psw|[_.-]pw)\b[ \t'"\\]{0,3}(?:=>|:=|=|:)|<[\w.:-]{0,64}(?:passw(?:or)?d|psw|[_.-]pw)\b` + xmlOpeningTagEnd + `)` + structuredValuePrefix
	metadataAssignment := metadataPrefix + metadataField
	timingAssignment := metadataPrefix + structuredFieldPattern(`elapsed|duration|average`)
	const phpType = `\??(?:bool|false|true|int|float|string|non-empty-string|array|resource|object|mixed|void|null|never|[A-Z][\w\\]*)(?:\[\])?`
	r := config.Rule{
		ID:          "generic-password",
		Confidence:  "low",
		Description: "Detected a potential hardcoded password literal, which may expose account credentials.",
		Regex:       `(?i)(?:` + passwordAssignmentRegex + `|` + authArgumentRegex + `|` + xmlPasswordRegex + `)`,
		Keywords: []string{
			"passw", "psw", "_pw", "-pw", ".pw",
			"login(", "login (",
			"log_in(", "log_in (",
			"authenticate(", "authenticate (",
		},
		Specificity: -80,
		Components: []config.Component{
			{
				RuleID:   "generic-username",
				Optional: true,
				Within:   "7L,200C",
			},
		},
		FilterExpr: structuredMatchContext + `// Schema fields describe a password; they do not assign one.
matchesAny(credentialMatch, [` + "`" + metadataAssignment + "`" + `])
// Timing fields require duration values; ordinary password literals still count.
|| (containsAny(finding["match"], ["{", "<"])
  && matchesAny(finding["secret"], [` + "`^(?:[0-9]+(?:\\.[0-9]+)?(?:ns|us|µs|μs|ms|s|m|h))+$`" + `])
  && matchesAny(credentialMatch, [` + "`" + timingAssignment + "`" + `]))
|| (
// Restrict nearby evidence to the password's line and the
// six lines on either side. The password key itself is intentionally excluded
// from the evidence patterns below.
let raw = finding["fragment_raw"];
let beforeLines = split(raw[
  max(finding["match_start_idx"] - 8192, 0):finding["match_start_idx"]
], "\n");
let afterLines = split(raw[
  finding["match_end_idx"]:min(finding["match_end_idx"] + 8192, len(raw))
], "\n");
let nearbyContext =
  join(beforeLines[max(len(beforeLines) - 7, 0):], "\n")
  + "\n"
  + join(afterLines[:min(len(afterLines), 7)], "\n");
let linePrefix = beforeLines[len(beforeLines) - 1];

// PHP signature maps assign parameter types after a function's return type.
// The same literal in an ordinary credential assignment remains reportable.
let isSignatureType = finding["secret"] == "string" && matchesAny(linePrefix, [
  ` + "`" + `['"][\w\\:]+['"][ \t]*=>[ \t]*\[[ \t]*['"](?:` + phpType + `(?:\|` + phpType + `)*)?['"][ \t]*,[^\]\r\n]*$` + "`" + `
]);

// Package manifests and lockfiles key dependencies by package name, so
// "@inquirer/password": "^5.2.2" pins a version rather than assigning a password.
let isPackageVersion = matchesAny(linePrefix, [
  ` + "`['\"](?:@[a-z0-9~-][a-z0-9._~-]*/(?:[a-z0-9._~-]*-)?|[a-z0-9~][a-z0-9._~-]*-)$`" + `
]) && matchesAny(finding["secret"], [
  ` + "`^[~^]?[0-9]+\\.[0-9]+\\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\\+[0-9A-Za-z.-]+)?(?:\\([^()\\r\\n]+\\))*$`" + `
]);

let hasAuthContext = matchesAny(nearbyContext, [
  // Authentication and connection calls.
  ` + "`(?i)(?:^|[^a-z0-9])(?:auth(?:enticate|entication)?|login|log[_.-]?in|sign[_.-]?in|connect(?:ion)?|open[_.-]?(?:connection|session)|create[_.-]?(?:connection|session)|bind)\\b[ \\t]*\\(`" + `,
  // Credential and connection configuration containers.
  ` + "`(?i)(?:^|[^a-z0-9])(?:basic[_.-]?auth|auth(?:entication)?[_.-]?(?:config|options|params)|credentials?|login[_.-]?(?:config|options|params)|connection[_.-]?(?:string|config|options|params)|data[_.-]?source|dsn)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:|\\{|\\()`" + `,
  // Assets commonly paired with credentials.
  ` + "`(?i)(?:^|[^a-z0-9])(?:host(?:name)?|server|endpoint|database|db[_.-]?(?:name|host|url)?|port|jdbc[_.-]?url|connection[_.-]?url)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:)[ \\t]{0,5}(?:\"[^\"\\r\\n]+\"|'[^'\\r\\n]+'|\\x60[^\\x60\\r\\n]+\\x60|[^\\s,;)}\\]]+)`" + `,
  // Nearby connection URI or service context.
  ` + "`(?i)\\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|redis|amqps?|ldaps?|smtps?|ftps?|ssh)://`" + `
]);
let hasIdentityFieldContext = matchesAny(nearbyContext, [
  ` + "`(?im)(?:^|[^a-z0-9])(?:username|user|login(?:[_.-]?name)?|email(?:[_.-]?address)?|uid|account(?:[_.-]?name)?|client(?:[_.-]?(?:id|name))?)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:)`" + `
]);
let isDirectAuthArgument = matchesAny(finding["match"], [
  ` + "`(?i)^(?:login|log_in)\\b[ \\t]*\\(`" + `,
  ` + "`(?i)^authenticate\\b[ \\t]*\\([ \\t]*[^,\\r\\n]*(?:user(?:name)?|account|email|login|uid)[^,\\r\\n]*,`" + `
]);
let isCommented = matchesAny(linePrefix, [
  ` + "`(?:^[ \\t]*(?:#|//|/\\*|\\*|--|;|<!--)|[ \\t](?:#|//|/\\*|--|<!--)[ \\t]*)`" + `
]);
let isInstructionalPlaceholder = matchesAny(finding["secret"], [
  ` + "`^(?:PGPASSWORD|[A-Z][A-Z0-9_]*_(?:PASSWORD|PASSWD|PWD)(?:_[A-Z0-9]+)*|(?:PASSWORD|PASSWD|PWD)_[A-Z0-9_]+)$`" + `,
  ` + "`(?i)^(?:(?:(?:an?|my)[ _.-]*)?example(?:[ _.-]*(?:password|passwd|pwd))?|(?:password|passwd|pwd)[ _.-]*example)(?:[ _.-]*[0-9]{1,4})?[!?.]*$`" + `,
  ` + "`(?i)^(?:password|passwd|pwd)?[ _-]?(?:goes[ _-]?here|replace[ _-]?me|insert[ _-].*here|not[ _-]?set)$`" + `
]);
let isCodeFile = matchesAny(attributes["path"], [
  ` + "`" + codeFilePathPattern + "`" + `
]);
let isIncFile = matchesAny(attributes["path"], [
  ` + "`" + incFilePathPattern + "`" + `
]);
let isUnquotedAssignment = matchesAny(finding["match"], [
  ` + "`^(?i:passw(?:or)?d|psw|[_.-]pw)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:)[ \\t]*[^\\x22\\x27\\x60 \\t\\r\\n]`" + `
]) && !matchesAny(finding["match"], [
  ` + "`" + `^(?i:passw(?:or)?d|psw|[_.-]pw)\b[ \t'"\\]{0,3}(?:=>|:=|=|:)` + structuredValuePrefix + `[\x22\x27\x60]` + "`" + `
]);
// .inc is shared across non-code config/template formats; suppress unquoted values
// only when the line is a Pascal type declaration, a dotted := member assignment,
// or nearby context matches Pascal/Delphi syntax.
let isDelphiIncValue = isIncFile && isUnquotedAssignment && (
  (
    matchesAny(afterLines[0], [` + "`" + pascalLineTailPattern + "`" + `])
    && matchesAny(finding["match"], [
      ` + "`" + `^(?i:passw(?:or)?d|psw|[_.-]pw)\b[ \t]*:[ \t]*(?i:` + pascalTypeName + `)[ \t]*;$` + "`" + `
    ])
  )
  || matchesAny(finding["match"], [
    ` + "`" + `^(?i:passw(?:or)?d|psw|[_.-]pw)\b[ \t]*:=[ \t]*[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+[ \t]*;$` + "`" + `
  ])
  || matchesAny(nearbyContext + "\n" + finding["line"], ` + pascalContextPatterns + `)
);
let isUnquotedCodeValue = (isCodeFile && isUnquotedAssignment) || isDelphiIncValue;
let isUnquotedExpression = isUnquotedAssignment && matchesAny(finding["secret"], [
  ` + "`^[A-Za-z_][A-Za-z0-9_-]*:\\[[^]\\r\\n]+\\]$`" + `,
  ` + "`^[A-Za-z_][A-Za-z0-9_]*[)}\\]]+(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*(?:\\([^)]*\\))?)*$`" + `
]);
let hasNonPlaintextPasswordContext = matchesAny(linePrefix + finding["match"], [
  ` + "`(?i)(?:^|[^a-z0-9])(?:enc|encrypt(?:ed|ion)?|hash(?:ed)?|encod(?:e|ed|ing)|cipher(?:text)?|seal(?:ed)?|vault(?:ed)?)(?:[_.-][a-z0-9]+){0,5}[_.-]?password\\b`" + `,
  ` + "`(?i)(?:^|[^a-z0-9])password[_.-]?(?:cipher(?:text)?|hash|digest|algorithm|scheme|encoding|format)\\b`" + `
]);
let hasNestedUnquotedAssignment = matchesAny(finding["match"], [
  ` + "`^(?i:passw(?:or)?d|psw|[_.-]pw)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:)[ \\t]{0,5}[^\"'\\x60\\r\\n]*[.,][A-Za-z_][A-Za-z0-9_-]*=`" + `
]);
let isEncryptedValue = matchesAny(finding["secret"], [
  // Serialized encryption envelopes and armored ciphertext.
  ` + "`(?i)^ENC\\[[A-Z0-9][A-Z0-9_.+/-]*(?:,|\\]|$)`" + `,
  ` + "`(?i)^ENC\\([A-Z0-9+/=_:.,-]{8,}\\)$`" + `,
  ` + "`(?i)^\\{cipher\\}.{4,}$`" + `,
  ` + "`^\\$ANSIBLE_VAULT(?:;|$)`" + `,
  ` + "`(?i)^!vault$`" + `,
  ` + "`^age-encryption\\.org/v[0-9]+$`" + `,
  ` + "`^-----BEGIN (?:AGE ENCRYPTED FILE|PGP MESSAGE|ENCRYPTED PRIVATE KEY)-----$`" + `,
  // OpenSSL salted output, HashiCorp Vault transit ciphertext, and Fernet.
  ` + "`^U2FsdGVkX1[A-Za-z0-9+/=]{8,}$`" + `,
  ` + "`^vault:v[0-9]+:[A-Za-z0-9+/=_-]{8,}$`" + `,
  ` + "`^gAAAAA[A-Za-z0-9_-]{70,}={0,2}$`" + `,
  // Compact JWE and encrypted PASETO (local-purpose) tokens.
  ` + "`^[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}$`" + `,
  ` + "`^v[124]\\.local\\.[A-Za-z0-9_-]{32,}(?:\\.[A-Za-z0-9_-]+)?$`" + `,
  // Windows DPAPI blobs in Base64 or exported SecureString hex form.
  ` + "`^AQAAANCMnd8BFdERjHoAwE/Cl\\+sBA[A-Za-z0-9+/=]{16,}$`" + `,
  ` + "`(?i)^01000000d08c9ddf0115d1118c7a00c04fc297eb01[0-9a-f]{16,}$`" + `
]);
let isCryptographicAlgorithm = matchesAny(finding["secret"], [
  // Common block ciphers with key sizes and/or modes.
  ` + "`(?i)^(?:AES|RIJNDAEL|ARIA|CAMELLIA)[-_/]?(?:128|192|256)(?:[-_/](?:ECB|CBC(?:[-_/]HMAC[-_/]SHA[-_]?(?:256|384|512))?|PCBC|CFB(?:8|64|128)?|OFB(?:8|64|128)?|CTR|CTS|CCM|GCM|GMAC|EAX|OCB|SIV|GCM[-_]?SIV|XTS|KW|KWP))?$`" + `,
  ` + "`(?i)^(?:AES|RIJNDAEL|ARIA|CAMELLIA)[-_/]?(?:ECB|CBC|PCBC|CFB(?:8|64|128)?|OFB(?:8|64|128)?|CTR|CTS|CCM|GCM|GMAC|EAX|OCB|SIV|GCM[-_]?SIV|XTS|KW|KWP)$`" + `,
  ` + "`(?i)^(?:(?:RIJNDAEL|ARIA|CAMELLIA|DES(?:[-_]?(?:EDE3?|3|X))?|DESEDE|3DES|TRIPLE[-_]?DES|BLOWFISH|BF|TWOFISH|SERPENT|CAST(?:5|128|256)?|IDEA|SEED|SM4|RC[2456]|ARCFOUR)[-_/](?:ECB|CBC|PCBC|CFB(?:8|64|128)?|OFB(?:8|64|128)?|CTR|CTS|CCM|GCM|GMAC|EAX|OCB|SIV|GCM[-_]?SIV|XTS|KW|KWP)|X?(?:CHACHA20|SALSA20)[-_/]POLY1305|AESWRAP(?:[-_]?(?:128|192|256))?|DESEDEWRAP)$`" + `,
  // Java Cryptography Architecture transformations and PBE names.
  ` + "`(?i)^(?:AES(?:[-_]?(?:128|192|256))?|ARIA(?:[-_]?(?:128|192|256))?|CAMELLIA(?:[-_]?(?:128|192|256))?|BLOWFISH|DES|DESEDE|RC2|RSA)/(?:ECB|CBC|PCBC|CFB(?:8|64|128)?|OFB(?:8|64|128)?|CTR|CTS|CCM|GCM)/(?:NO|PKCS[157]|ISO10126|OAEPWITH(?:MD5|SHA[-_]?(?:1|224|256|384|512))ANDMGF1)PADDING$`" + `,
  ` + "`(?i)^PBEWITH(?:HMAC)?(?:MD5|SHA(?:1|224|256|384|512))AND(?:AES(?:[-_]?(?:128|256))?|DES(?:EDE)?|TRIPLEDES|RC[24](?:[-_]?(?:40|128))?)$`" + `,
  // JOSE/JWE key-management and content-encryption identifiers.
  ` + "`(?i)^(?:RSA1_5|RSA-OAEP(?:-(?:256|384|512))?|ECDH-ES(?:\\+A(?:128|192|256)(?:GCM)?KW)?|A(?:128|192|256)(?:KW|GCMKW|GCM|CBC-HS(?:256|384|512))|PBES2-HS(?:256|384|512)\\+A(?:128|192|256)KW)$`" + `,
  // Other explicit asymmetric encryption and key-wrapping descriptors.
  ` + "`(?i)^(?:RSA(?:ES)?[-_/](?:OAEP(?:[-_/](?:MD5|SHA[-_]?(?:1|224|256|384|512)))?|PKCS1(?:[-_]?V?1[_.]5)?|NO[-_]?PADDING)|ECIES(?:[-_/](?:P(?:256|384|521)|SECP(?:256K1|256R1|384R1|521R1)))?|ELGAMAL[-_/](?:ECB|OAEP|PKCS1)|SM2[-_/](?:C1C2C3|C1C3C2))$`" + `,
  // Composite hash, MAC, signature, and password-derivation identifiers.
  ` + "`(?i)^(?:HMAC[-_]?(?:MD5|SHA[-_]?(?:1|224|256|384|512)|SHA3[-_]?(?:224|256|384|512))|PBKDF2[-_/](?:HMAC[-_]?)?(?:SHA[-_]?(?:1|224|256|384|512))|HKDF[-_/]SHA[-_]?(?:1|224|256|384|512)|(?:RSA|DSA|ECDSA|ED25519)[-_/](?:MD5|SHA[-_]?(?:1|224|256|384|512)|SHA3[-_]?(?:224|256|384|512))|(?:MD5|SHA[-_]?(?:1|224|256|384|512)|SHA3[-_]?(?:224|256|384|512))[-_/](?:RSA|DSA|ECDSA|ED25519))$`" + `,
  // TLS and OpenSSH cipher-suite identifiers.
  ` + "`(?i)^TLS_(?:(?:AES_(?:128|256)_GCM|CHACHA20_POLY1305)_SHA(?:256|384)|[A-Z0-9]+(?:_[A-Z0-9]+)*_WITH_[A-Z0-9]+(?:_[A-Z0-9]+)*)$`" + `,
  ` + "`(?i)^(?:AES(?:128|192|256)-(?:CBC|CTR|GCM)|CHACHA20-POLY1305)@OPENSSH\\.COM$`" + `
]);
let isContextualAlgorithmName = hasNonPlaintextPasswordContext && matchesAny(finding["secret"], [
  // A field name can disambiguate an exact algorithm name, but cannot by
  // itself prove that an arbitrary value is encrypted or hashed.
  ` + "`(?i)^(?:AES|RIJNDAEL|ARIA|CAMELLIA|CHACHA20|XCHACHA20|SALSA20|XSALSA20|DES|DESEDE|3DES|TRIPLE[-_]?DES|TWOFISH|SERPENT|CAST(?:5|128|256)|IDEA|SEED|SM4|RC[2456]|ARCFOUR|RSA|ECIES|ELGAMAL|SM2|MD5|SHA[-_]?(?:1|224|256|384|512)|SHA3[-_]?(?:224|256|384|512)|BLAKE2[BS](?:[-_]?(?:256|512))?|BLAKE3|RIPEMD[-_]?(?:128|160|256|320)|WHIRLPOOL|SM3|PBKDF2|SCRYPT|BCRYPT|ARGON2(?:D|I|ID)?|HKDF|YESCRYPT)$`" + `
]);
let level = (
  (
    isDirectAuthArgument
    || (hasAuthContext && hasIdentityFieldContext)
  )
  && !isCommented
  && !isInstructionalPlaceholder
) ? "medium" : "low";
let _ = setConfidence(level);

matchesAny(finding["secret"], [
  // Regex capture groups are examples of patterns, not password literals.
  ` + "`^\\((?:\\?:)?(?:\\.[*+]|\\[[^]\\r\\n]+\\][*+])\\??\\)$`" + `,
  ` + "`^\\*+$`" + `,
  ` + "`^\\.+$`" + `,
  ` + "`(?i)^x{4,}$`" + `,
  ` + "`(?i)^\\[?(?:redacted|masked|filtered)\\]?$`" + `,
  ` + "`^•+$`" + `,
  ` + "`^\\$\\{.*}$`" + `,
  ` + "`^\\$\\([^\\r\\n]+\\)$`" + `,
  ` + "`^#\\{[^}\\r\\n]+}$`" + `,
  ` + "`^\\{\\{[ \\t]*.+[ \\t]*}}$`" + `,
  ` + "`^%\\{[^}]+}$`" + `,
  ` + "`^\\$[A-Za-z_][A-Za-z0-9_]*$`" + `,
  ` + "`(?i)^\\$env:[A-Za-z_][A-Za-z0-9_]*$`" + `,
  ` + "`^%[A-Za-z_][A-Za-z0-9_]*%$`" + `,
  ` + "`^<[^>]+>$`" + `,
  ` + "`^<[^>\\s]+$`" + `,
  ` + "`^\\{[^}]+}$`" + `,
  ` + "`(?i)^(?:your[_-]?password|placeholder|forbidden_value)$`" + `,
  ` + "`^\\([A-Za-z_][A-Za-z0-9_.]*(?:[ \\t]+[A-Za-z_][A-Za-z0-9_.]*)*\\)$`" + `,
  ` + "`^\\$\\(`" + `,
  ` + "`(?:\\$\\{|#\\{|\\{\\{|%\\{)`" + `,
  ` + "`%\\([A-Za-z_][A-Za-z0-9_]*\\)[#0 +\\-]?[0-9.]*(?:[diouxXeEfFgGcrs%])`" + `,
  ` + "`(?i)^--?passw(?:or)?d$`" + `,
  ` + "`^\\$2[abxy]\\$[0-9]{2}\\$[./A-Za-z0-9]{7,}$`" + `,
  ` + "`(?i)^\\$pbkdf2[-_][^$]+\\$.*$`" + `,
  ` + "`(?i)^(?:pbkdf2_(?:sha1|sha256)|bcrypt_sha256|argon2|scrypt|sha1|md5|crypt)\\$`" + `,
  ` + "`(?i)^\\$(?:1|5|6|7|y|gy|argon2(?:d|i|id)|scrypt|pbkdf2(?:[-_]sha(?:1|224|256|384|512))?|apr1)\\$`" + `,
  ` + "`^\\$[PH]\\$[./A-Za-z0-9]{20,}$`" + `,
  ` + "`(?i)^\\{(?:SSHA(?:256|384|512)?|SHA(?:256|384|512)?|MD5|CRYPT|BCRYPT|PBKDF2)}`" + `,
  ` + "`(?i)^SCRAM-SHA-(?:1|256|512)\\$`" + `,
  ` + "`(?i)^md5[0-9a-f]{32}$`" + `,
  ` + "`^\\*[0-9A-F]{40}$`" + `
])
// Do not let a CDATA capture backtrack across an earlier section's terminator.
|| (startsWithAny(finding["match"], ["<"]) && containsAny(finding["secret"], ["]]>"]))
|| isEncryptedValue
|| isSignatureType
|| isPackageVersion
|| isCryptographicAlgorithm
|| isContextualAlgorithmName
|| isUnquotedCodeValue
|| isUnquotedExpression
|| hasNestedUnquotedAssignment
|| matchesAny(finding["match"], [
  ` + "`^(?i:passw(?:or)?d|psw|[_.-]pw)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:)[ \\t]*(?i:nil|null|none|undefined|true|false|string|str|text|integer|int|number|boolean|bool|object)(?:[ \\t]*[,;)}\\]\\r\\n]|[ \\t]*$|\\\\[nr])`" + `,
  ` + "`^(?i:passw(?:or)?d|psw|[_.-]pw)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:)[ \\t]*(?:[$@][A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*|\\[[^]\\r\\n]+\\]|\\([^,\\r\\n)]*\\)?)*|:[A-Za-z_][A-Za-z0-9_]*|(?:::)?[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*::[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*|(?i:process\\.env|config|settings|credentials?|secrets?|var|local|module|data)(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*|\\[[^]\\r\\n]+\\])+|[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*(?:\\[[^]\\r\\n]+\\]|\\([^,\\r\\n)]*\\)?)(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*|\\[[^]\\r\\n]+\\]|\\([^,\\r\\n)]*\\)?)*|[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*\\.(?i:(?:[a-z0-9]+_)*(?:passw(?:or)?d|psw|token|secret|hex)))[)}\\]]*\\\\?(?:[ \\t]*[,;)}\\]\\r\\n]|[ \\t]*$|\\\\[nr])`" + `
])
)`,
	}
	r.Tests = []config.RuleTest{
		rulebuilder.Match("true positive 1", "password: hunter2", "hunter2"),
		rulebuilder.Match("true positive 2", "password: Zf3D0LXCM3EIMbgJpUNnkRtOfOueHznB", "Zf3D0LXCM3EIMbgJpUNnkRtOfOueHznB"),
		rulebuilder.Match("true positive 3", `password = "the quick brown fox jumps over lazy dogs"`, "the quick brown fox jumps over lazy dogs"),
		rulebuilder.Match("true positive 4", `password = "MyPassword123!"`, "MyPassword123!"),
		rulebuilder.Match("true positive 5", `password = "myAES256_GCMpassword"`, "myAES256_GCMpassword"),
		rulebuilder.Match("true positive 6", `password = "rsa-admin-2026"`, "rsa-admin-2026"),
		rulebuilder.Match("true positive 7", `password = "sha256-is-not-my-password"`, "sha256-is-not-my-password"),
		rulebuilder.Match("true positive 8", `encrypted_password: "hunter2"`, "hunter2"),
		rulebuilder.Match("true positive 9", `enc_password: "hunter2"`, "hunter2"),
		rulebuilder.Match("true positive 10", `vault_password: "hunter2"`, "hunter2"),
		rulebuilder.Match("true positive 11", `encrypted_password: "Blowfish"`, "Blowfish"),
		rulebuilder.Match("true positive 12", `password = "hunter2" # development password`, "hunter2"),
		rulebuilder.Match("true positive 13", `password = "hunter2" // TODO: move to vault`, "hunter2"),
		rulebuilder.Match("true positive 14", `password: "hunter2" -- local database`, "hunter2"),
		rulebuilder.Match("true positive 15", `password = "PASSWORD"`, "PASSWORD"),
		{
			Name:  "true positive 16",
			Input: "credentials: {\nusername: alice\npassword: hunter2\n}",
			Expect: []config.ExpectedFinding{
				{Secret: "hunter2", ComponentSets: []map[string]string{{"generic-username": "alice"}}},
			},
		},
		{
			Name:  "true positive 17",
			Input: "USERNAME=alice@example.com\nPASSWORD=hunter2",
			Expect: []config.ExpectedFinding{
				{Secret: "hunter2", ComponentSets: []map[string]string{{"generic-username": "alice@example.com"}}},
			},
		},
		rulebuilder.Match("true positive 18", "login({\nusername = process.env.USERNAME\npasswd = \"g4F!mQ8#vZ2@rT6$xK9\"\n})", "g4F!mQ8#vZ2@rT6$xK9"),
		rulebuilder.Match("true positive 19", "auth_config: {\npsw: hunter2\n}", "hunter2"),
		rulebuilder.Match("true positive 20", "database.host = db.internal\ndatabase_pw = \"J8s!vR4#qL7@nT2$xM6\"", "J8s!vR4#qL7@nT2$xM6"),
		rulebuilder.Match("true positive 21", "service.connect(\n  service-pw: Qv7D0LXCM3EIMbgJpUNnkRtOfOueHznB\n)", "Qv7D0LXCM3EIMbgJpUNnkRtOfOueHznB"),
		rulebuilder.Match("true positive 22", "dsn: postgres://db.internal/app\nclient.pw = \"m4F!qK8#zR2@tV6$xN9\"", "m4F!qK8#zR2@tV6$xN9"),
		rulebuilder.Match("true positive 23", "login({\n  \"password\": \"#exFfrbtEpo&RaTkZ#%*zFgS\"\n})", "#exFfrbtEpo&RaTkZ#%*zFgS"),
		rulebuilder.Match("true positive 24", `smtp.login(username, "hunter2")`, "hunter2"),
		rulebuilder.Match("true positive 25", `login(user, "root")`, "root"),
		rulebuilder.Match("true positive 26", `login(user, "PASSWD")`, "PASSWD"),
		rulebuilder.Match("true positive 27", `client.authenticate(user, "password1")`, "password1"),
		rulebuilder.Match("true positive 28", `client.authenticate(request, "basic")`, "basic"),
		rulebuilder.Match("true positive 29", "service.log_in(account, 'correct horse battery staple')", "correct horse battery staple"),
		rulebuilder.NoMatch("false positive 1", "password: four"),
		rulebuilder.NoMatch("false positive 2", "username: alice\npassword = process.env.PASSWORD"),
		rulebuilder.NoMatch("false positive 3", "database.host = db.internal\ndatabase_pw = undefined"),
		rulebuilder.NoMatch("false positive 4", "username: alice\npassword = \"your_password\""),
		rulebuilder.NoMatch("false positive 5", "postgres://user:hunter2@example.com/db"),
		rulebuilder.NoMatch("false positive 6", `ldap.bind(user, "hunter2")`),
		rulebuilder.NoMatch("false positive 7", `log.in(user, "hunter2")`),
		rulebuilder.NoMatch("false positive 8", `log-in(user, "hunter2")`),
		rulebuilder.NoMatch("false positive 9", "enc_sssd_sa_password: ENC[AES256_GCM,data:XYZ,iv:ABC,tag:DEF,type:str]"),
		rulebuilder.NoMatch("false positive 10", `password: "AES-256-GCM"`),
		rulebuilder.NoMatch("false positive 11", `password: "AES_256_CBC_HMAC_SHA_256"`),
		rulebuilder.NoMatch("false positive 12", `password: "AES/GCM"`),
		rulebuilder.NoMatch("false positive 13", `password: "AESWrap_256"`),
		rulebuilder.NoMatch("false positive 14", `password: "CAMELLIA-256-CBC"`),
		rulebuilder.NoMatch("false positive 15", `password: "ARIA_192_GCM"`),
		rulebuilder.NoMatch("false positive 16", `password: "CHACHA20-POLY1305"`),
		rulebuilder.NoMatch("false positive 17", `password: "XSALSA20-POLY1305"`),
		rulebuilder.NoMatch("false positive 18", `password: "DES-EDE3-CBC"`),
		rulebuilder.NoMatch("false positive 19", `password: "SM4-CTR"`),
		rulebuilder.NoMatch("false positive 20", `password: "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"`),
		rulebuilder.NoMatch("false positive 21", `password: "PBEWithHmacSHA256AndAES_256"`),
		rulebuilder.NoMatch("false positive 22", `password: "PBES2-HS256+A128KW"`),
		rulebuilder.NoMatch("false positive 23", `password: "$ANSIBLE_VAULT;1.2;AES256;dev"`),
		rulebuilder.NoMatch("false positive 24", `password: "{cipher}AQB4aLongEncryptedValue"`),
		rulebuilder.NoMatch("false positive 25", `password: "ENC(VeryLongEncryptedPayload123==)"`),
		rulebuilder.NoMatch("false positive 26", `password: "U2FsdGVkX19hbG90b2ZjaXBoZXJ0ZXh0"`),
		rulebuilder.NoMatch("false positive 27", `password: "vault:v1:AbCdEfGhIjKlMnOpQrStUvWxYz012345"`),
		rulebuilder.NoMatch("false positive 28", `password: "$argon2id$v=19$m=65536,t=3,p=4$YWJj$ZGVm"`),
		rulebuilder.NoMatch("false positive 29", `password: "SCRAM-SHA-512$4096:c2FsdA==$c3RvcmVkOnNlcnZlcg=="`),
		rulebuilder.NoMatch("false positive 30", `"@inquirer/password": "^5.2.2",`),
		rulebuilder.NoMatch("false positive 31", "'@inquirer/password': 4.0.23(@types/node@22.20.5)"),
		rulebuilder.NoMatch("false positive 32", `"generate-password": "~1.7.1"`),
		rulebuilder.Match("true positive 30", `"db_password": "^5.2.2"`, "^5.2.2"),
		rulebuilder.Match("true positive 31", `"@acme/password": "hunter2-prod"`, "hunter2-prod"),
		{Name: "Delphi .pas type declaration", Input: "Password: WideString;", Attributes: map[string]string{"path": "MainForm.pas"}, Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .pas variable assignment", Input: "Password := edtPassword.Text;", Attributes: map[string]string{"path": "MainForm.pas"}, Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .pas short variable assignment", Input: "Password := _Pass;", Attributes: map[string]string{"path": "MainForm.pas"}, Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .dfm form component", Input: "object edtPassword: TEdit", Attributes: map[string]string{"path": "LoginForm.dfm"}, Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .dpk unquoted assignment", Input: "Password := DefaultPass;", Attributes: map[string]string{"path": "MyPackage.dpk"}, Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .inc type declaration", Input: "Password: WideString;", Attributes: map[string]string{"path": "Types.inc"}, Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .inc standalone dotted variable assignment", Input: "Password := edtPassword.Text;", Attributes: map[string]string{"path": "Auth.inc"}, Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .inc variable assignment in procedure context", Input: "procedure InitAuth;\nbegin\n  Password := DefaultPass;\nend;", Attributes: map[string]string{"path": "Auth.inc"}, Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .inc directive context custom type", Input: "{$IFDEF UNICODE}\n  Password: TCustomSecret;\n{$ENDIF}", Attributes: map[string]string{"path": "Types.inc"}, Expect: []config.ExpectedFinding{}},
		{Name: "Inno Setup .iss unquoted assignment", Input: "Password := WizardForm.PasswordEdit.Text;", Attributes: map[string]string{"path": "Setup.iss"}, Expect: []config.ExpectedFinding{}},
		{Name: "Inno Setup .isl translation entry", Input: "Password=Contraseña", Attributes: map[string]string{"path": "Spanish.isl"}, Expect: []config.ExpectedFinding{}},
		{Name: "Delphi uppercase .PAS.template", Input: "Password: WideString;", Attributes: map[string]string{"path": "Auth.PAS.template"}, Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .pas quoted password literal", Input: "Password := 'hunter2';", Attributes: map[string]string{"path": "MainForm.pas"}, Expect: []config.ExpectedFinding{{Secret: "hunter2"}}},
		{Name: "Delphi .dfm quoted password property", Input: "  Password = 'hunter2'", Attributes: map[string]string{"path": "LoginForm.dfm"}, Expect: []config.ExpectedFinding{{Secret: "hunter2"}}},
		{Name: "Delphi .inc quoted password literal", Input: "{$IFDEF DEBUG}\n  Password := 'hunter2';\n{$ENDIF}", Attributes: map[string]string{"path": "Auth.inc"}, Expect: []config.ExpectedFinding{{Secret: "hunter2"}}},
		{Name: "Inno Setup .iss quoted password literal", Input: "Password := 'hunter2';", Attributes: map[string]string{"path": "Setup.iss"}, Expect: []config.ExpectedFinding{{Secret: "hunter2"}}},
		{Name: "non-Delphi .inc unquoted password", Input: "password=abcde", Attributes: map[string]string{"path": "config.inc"}, Expect: []config.ExpectedFinding{{Secret: "abcde"}}},
		{Name: "non-Delphi .inc colon password", Input: "password: hunter2", Attributes: map[string]string{"path": "settings.inc"}, Expect: []config.ExpectedFinding{{Secret: "hunter2"}}},
		{Name: "non-Delphi .inc semicolon non-type password", Input: "password: hunter2;", Attributes: map[string]string{"path": "settings.inc"}, Expect: []config.ExpectedFinding{{Secret: "hunter2"}}},
		{Name: "Makefile .inc := password without semicolon", Input: "DB_PASSWORD := hunter2", Attributes: map[string]string{"path": "vars.inc"}, Expect: []config.ExpectedFinding{{Secret: "hunter2"}}},
		{Name: "non-Delphi .inc semicolon := password", Input: "password := hunter2;", Attributes: map[string]string{"path": "config.inc"}, Expect: []config.ExpectedFinding{{Secret: "hunter2"}}},
		{Name: "non-Delphi .inc Smarty and shell context", Input: "function setup() {\n  type=object\n  # procedure for setup {$user}\n  password=abcde\n}", Attributes: map[string]string{"path": "deploy.inc"}, Expect: []config.ExpectedFinding{{Secret: "abcde"}}},
		{
			Name:       "non-Delphi .inc username and password pair",
			Input:      "username=alice\npassword=abcde",
			Attributes: map[string]string{"path": "db.inc"},
			Expect: []config.ExpectedFinding{
				{Secret: "abcde", ComponentSets: []map[string]string{{"generic-username": "alice"}}},
			},
		},
		{
			Name:       "non-Delphi .inc semicolon := username and password pair",
			Input:      "username := alice;\npassword := hunter2;",
			Attributes: map[string]string{"path": "db.inc"},
			Expect: []config.ExpectedFinding{
				{Secret: "hunter2", ComponentSets: []map[string]string{{"generic-username": "alice"}}},
			},
		},
	}
	return r
}

var _ = rulebuilder.Add(config.Rule{
	ID:          "generic-username",
	Confidence:  "low",
	Description: "Detected a username-like value used as a component of the generic-password rule.",
	Regex:       `(?m)(?:^|[^a-zA-Z0-9])(?i:username|user|login(?:[_.-]?name)?|email(?:[_.-]?address)?|uid|account(?:[_.-]?name)?|client(?:[_.-]?(?:id|name))?)\b[ \t'"\\]{0,3}(?:=>|:=|=|:)[ \t]{0,5}(?:"((?:\\.|[^"\\\r\n]){3,250})"|'((?:\\.|[^'\\\r\n]){3,250})'|\x60((?:\\.|[^\x60\\\r\n]){3,250})\x60|([^:=\s'"\x60,;][^\s'"\x60,;]{2,249}))(?:[ \t]*[,;)}\]\r\n]|[ \t]*$|\\[nr])`,
	Keywords: []string{
		"user",
		"login",
		"email",
		"uid",
		"account",
		"client",
	},
	SkipReport: true,
	FilterExpr: `// An unquoted value is an ambiguous scalar in configuration, but
// not a string literal in the source languages recognized below.
let isCodeFile = matchesAny(attributes["path"], [
  ` + "`" + codeFilePathPattern + "`" + `
]);
let isIncFile = matchesAny(attributes["path"], [
  ` + "`" + incFilePathPattern + "`" + `
]);
let isUnquotedAssignment = matchesAny(finding["match"], [
  ` + "`^(?:[^a-zA-Z0-9])?(?i:username|user|login(?:[_.-]?name)?|email(?:[_.-]?address)?|uid|account(?:[_.-]?name)?|client(?:[_.-]?(?:id|name))?)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:)[ \\t]*[^\\x22\\x27\\x60 \\t\\r\\n]`" + `
]) && !matchesAny(finding["match"], [
  ` + "`^(?:[^a-zA-Z0-9])?(?i:username|user|login(?:[_.-]?name)?|email(?:[_.-]?address)?|uid|account(?:[_.-]?name)?|client(?:[_.-]?(?:id|name))?)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:)[ \\t]*[\\x22\\x27\\x60]`" + `
]);
// .inc is shared across non-code config/template formats; suppress unquoted values
// only when the line is a Pascal type declaration, a dotted := member assignment,
// or nearby context matches Pascal/Delphi syntax.
let isDelphiIncValue = isIncFile && isUnquotedAssignment && (
  let raw = finding["fragment_raw"];
  let beforeLines = split(raw[
    max(finding["match_start_idx"] - 8192, 0):finding["match_start_idx"]
  ], "\n");
  let afterLines = split(raw[
    finding["match_end_idx"]:min(finding["match_end_idx"] + 8192, len(raw))
  ], "\n");
  let nearbyContext =
    join(beforeLines[max(len(beforeLines) - 7, 0):], "\n")
    + "\n"
    + join(afterLines[:min(len(afterLines), 7)], "\n");
  (
    matchesAny(afterLines[0], [` + "`" + pascalLineTailPattern + "`" + `])
    && matchesAny(finding["match"], [
      ` + "`" + `^(?:[^a-zA-Z0-9])?(?i:username|user|login(?:[_.-]?name)?|email(?:[_.-]?address)?|uid|account(?:[_.-]?name)?|client(?:[_.-]?(?:id|name))?)\b[ \t]*:[ \t]*(?i:` + pascalTypeName + `)[ \t]*;$` + "`" + `
    ])
  )
  || matchesAny(finding["match"], [
    ` + "`" + `^(?:[^a-zA-Z0-9])?(?i:username|user|login(?:[_.-]?name)?|email(?:[_.-]?address)?|uid|account(?:[_.-]?name)?|client(?:[_.-]?(?:id|name))?)\b[ \t]*:=[ \t]*[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+[ \t]*;$` + "`" + `
  ])
  || matchesAny(nearbyContext + "\n" + finding["line"], ` + pascalContextPatterns + `)
);
let isUnquotedCodeValue = (isCodeFile && isUnquotedAssignment) || isDelphiIncValue;

isUnquotedCodeValue
|| matchesAny(finding["secret"], [
  ` + "`^\\*+$`" + `,
  ` + "`^\\.+$`" + `,
  ` + "`(?i)^x{4,}$`" + `,
  ` + "`^•+$`" + `,
  ` + "`^\\$\\{.*}$`" + `,
  ` + "`^\\$\\([^\\r\\n]+\\)$`" + `,
  ` + "`^#\\{[^}\\r\\n]+}$`" + `,
  ` + "`^\\{\\{[ \\t]*.+[ \\t]*}}$`" + `,
  ` + "`^%\\{[^}]+}$`" + `,
  ` + "`^<[^>]+>$`" + `,
  ` + "`^<[^>\\s]+$`" + `,
  ` + "`^\\{[^}]+}$`" + `,
  ` + "`(?i)^\\[?(?:redacted|masked|filtered)\\]?$`" + `,
  ` + "`^(?:USERNAME|USER_NAME|USER|LOGIN|LOGIN_NAME|ACCOUNT_NAME|EMAIL|EMAIL_ADDRESS|UID|CLIENT|CLIENT_ID|CLIENT_NAME)$`" + `,
  ` + "`(?i)^(?:your|example)[_-]?(?:username|user_name|user|login|login_name|account_name|email|email_address|uid|client(?:_id|_name)?)$`" + `
])
|| matchesAny(finding["match"], [
  ` + "`^(?:[^a-zA-Z0-9])?(?i:username|user|login(?:[_.-]?name)?|email(?:[_.-]?address)?|uid|account(?:[_.-]name)?|client(?:[_.-]?(?:id|name))?)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:)[ \\t]*(?i:nil|null|none|undefined|true|false|string|str|text|integer|int|number|boolean|bool|object)(?:[ \\t]*[,;)}\\]\\r\\n]|[ \\t]*$|\\\\[nr])`" + `,
  ` + "`^(?:[^a-zA-Z0-9])?(?i:username|user|login(?:[_.-]?name)?|email(?:[_.-]?address)?|uid|account(?:[_.-]name)?|client(?:[_.-]?(?:id|name))?)\\b[ \\t'\"\\\\]{0,3}(?:=>|:=|=|:)[ \\t]*(?:[$@][A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*|\\[[^]\\r\\n]+\\]|\\([^,\\r\\n)]*\\)?)*|:[A-Za-z_][A-Za-z0-9_]*|(?:::)?[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*::[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*|(?i:process\\.env|config|settings|credentials?|secrets?|var|local|module|data)(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*|\\[[^]\\r\\n]+\\])+|[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*(?:\\[[^]\\r\\n]+\\]|\\([^,\\r\\n)]*\\)?)(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*|\\[[^]\\r\\n]+\\]|\\([^,\\r\\n)]*\\)?)*|[A-Za-z_][A-Za-z0-9_]*(?:(?:\\.|::)[A-Za-z_][A-Za-z0-9_]*)*\\.(?i:(?:[a-z0-9]+_)*(?:username|user|login(?:_name)?|email(?:_address)?|uid|account(?:_name)?|client(?:_(?:id|name))?|id)))[)}\\]]*\\\\?(?:[ \\t]*[,;)}\\]\\r\\n]|[ \\t]*$|\\\\[nr])`" + `
])`,
	Tests: []config.RuleTest{
		rulebuilder.MatchComponent("true positive 1", "username: alice", "alice"),
		rulebuilder.MatchComponent("true positive 2", `login = "alice@example.com"`, "alice@example.com"),
		rulebuilder.MatchComponent("true positive 3", "client_id: service-client", "service-client"),
		rulebuilder.MatchComponent("true positive 4", "clientId: service-client", "service-client"),
		rulebuilder.NoMatchComponent("false positive 1", "user: me"),
		rulebuilder.NoMatchComponent("false positive 2", "username = process.env.USERNAME"),
		rulebuilder.NoMatchComponent("false positive 3", `username = "your_username"`),
		{Name: "Delphi .pas type declaration", Input: "Username: WideString;", Attributes: map[string]string{"path": "MainForm.pas"}, Mode: "match", Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .dfm form component", Input: "object edt_username: TEdit", Attributes: map[string]string{"path": "LoginForm.dfm"}, Mode: "match", Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .dpk unquoted assignment", Input: "Username := DefaultUser;", Attributes: map[string]string{"path": "MyPackage.dpk"}, Mode: "match", Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .inc type declaration", Input: "Username: WideString;", Attributes: map[string]string{"path": "Types.inc"}, Mode: "match", Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .inc standalone dotted variable assignment", Input: "Username := edtUsername.Text;", Attributes: map[string]string{"path": "Auth.inc"}, Mode: "match", Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .inc variable assignment in procedure context", Input: "procedure InitAuth;\nbegin\n  Username := DefaultUser;\nend;", Attributes: map[string]string{"path": "Auth.inc"}, Mode: "match", Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .inc record context custom type", Input: "type\n  TCred = record\n    Username: TCustomUser;\n  end;", Attributes: map[string]string{"path": "Types.inc"}, Mode: "match", Expect: []config.ExpectedFinding{}},
		{Name: "Inno Setup .iss unquoted assignment", Input: "Username := WizardForm.UserEdit.Text;", Attributes: map[string]string{"path": "Setup.iss"}, Mode: "match", Expect: []config.ExpectedFinding{}},
		{Name: "Inno Setup .isl translation entry", Input: "Username=Usuario", Attributes: map[string]string{"path": "Spanish.isl"}, Mode: "match", Expect: []config.ExpectedFinding{}},
		{Name: "Delphi .pas quoted username literal", Input: "Username := 'alice';", Attributes: map[string]string{"path": "MainForm.pas"}, Mode: "match", Expect: []config.ExpectedFinding{{Secret: "alice"}}},
		{Name: "Delphi .inc quoted username literal", Input: "{$IFDEF DEBUG}\n  Username := 'alice';\n{$ENDIF}", Attributes: map[string]string{"path": "Auth.inc"}, Mode: "match", Expect: []config.ExpectedFinding{{Secret: "alice"}}},
		{Name: "non-Delphi .inc unquoted username", Input: "username=alice", Attributes: map[string]string{"path": "config.inc"}, Mode: "match", Expect: []config.ExpectedFinding{{Secret: "alice"}}},
		{Name: "non-Delphi .inc semicolon := username", Input: "username := alice;", Attributes: map[string]string{"path": "config.inc"}, Mode: "match", Expect: []config.ExpectedFinding{{Secret: "alice"}}},
	},
})
