# Contribution guidelines

## General

### Issues

If you have a feature or bug fix you would like to contribute please check if
there are any open issues describing your proposed addition. If there are open
issues, make a comment stating you are working on fixing or implementing said
issue. If not, then please open an issue describing your addition. Make sure to
link your PR to an issue.

### Pull Requests

Make sure your tests pass. Run benchmarks if it's touching any critical scanning.
New rules better not be shit

### Code organization

Organize Go packages around cohesive files rather than one file per feature,
PR, or small helper.

- **Default to keeping a struct, its methods, and its supporting helpers in the
  same file.** This includes exported and unexported methods, especially on
  public SDK types. Use `analyze/analyzer.go` as the model: `Analyzer`, its
  direct credential operations, streaming methods, and requirement queries all
  live together.
- **Do not create a new file for each feature, operation, option struct, or
  small helper.** Add new methods and helpers alongside the code they serve.
  File length alone is not a reason to split a file.
- **Split files only for clear boundaries:** platform/build-tag splits (such as
  `_unix.go` and `_windows.go`) or substantial, distinct subsystems whose
  separation makes the package genuinely easier to navigate (such as provider
  bindings in `internal/exprruntime` or packfile, history, and reflog handling
  in `sources/gogit`). When a domain grows large enough for its own file,
  prefer giving it cohesive types or functions rather than scattering methods
  of one catch-all struct across many files.
- Read the existing package before adding files. Follow its ownership and
  layout; do not reintroduce files that were deliberately consolidated.

### Tests

Tests should protect meaningful behavior and be easy to find and maintain.
More test files and more assertions are not goals in themselves.

- **Use the existing test file for the behavior you are changing.** Read the
  package's tests before adding another file. For example, a regression proving
  that scans never execute revocation belongs in `pipeline/pipeline_test.go`.
- **Do not create a new test file for every feature, bug fix, or PR.** A single
  regression or a few related cases usually belong alongside existing coverage.
  Create a separate file when it owns a distinct area of behavior or a substantial
  test suite whose separation makes the package easier to navigate.
- Extend an existing table or reuse its fixtures when the new case exercises
  the same contract. Avoid duplicating setup and helpers across small files.
- Test observable results and consequential failure modes: incorrect findings,
  leaked credentials, unintended provider requests, broken cancellation, or
  incorrect command behavior. Avoid tests that merely restate implementation
  details, check that code contains a string, or repeat coverage at every layer
  without catching a different failure.
- Straightforward renames and documentation edits generally do not need new
  tests. Update affected existing tests and run the relevant checks.
- During review, consolidate overlapping tests and remove redundant assertions.
  Preserve useful regression coverage when reorganizing files.

## Adding new Betterleaks rules

See the [provider guide](../docs/provider_guide.md) for credential design,
validation and revocation API contracts, and testing the credential lifecycle.

Rules for the [default configuration](../config/betterleaks.toml) live in
[`rules/`](../rules), one file per provider. Rules that are not specific to a
provider, such as generic API keys and passwords, live in
[`rules/generic/`](../rules/generic). `config/betterleaks.toml` is generated
from them.

1. Run `make newrule NAME={provider}` to create `rules/{provider}.go` from a
   template, or add to the provider's existing file. Each rule registers
   itself with `rulebuilder.Add`; there is no list to update.
   The helpers live in [`internal/rulebuilder`](../internal/rulebuilder).
   Here's a rule modeled on `beamer.go`, with comments added for context:

   ```golang
   package rules

   import (
       "github.com/betterleaks/betterleaks/v2/config"
       "github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
   )

   var _ = rulebuilder.Add(config.Rule{
       // Unique ID for the rule
       ID: "beamer-api-token",

       // Human readable description of the rule
       Description: "Detected a Beamer API token, potentially compromising content management and exposing sensitive notifications and updates.",
       Confidence:  "medium",

       // Regex used for detecting secrets. See below for more details
       Regex: rulebuilder.ProviderAssignment([]string{"beamer"}, `(?i)b_[a-z0-9=_\-]{44}`),

       // Lowercase keywords used for string matching on fragments (think of this as a prefilter)
       Keywords: []string{"beamer"},

       // Inputs the rule must and must not detect
       Tests: []config.RuleTest{
           rulebuilder.Match("assignment", `beamerToken = "b_ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903f"`, "b_ki=bm50nvcz3-wjwuth1tchax6992fd-41l48soc903f"),
           rulebuilder.NoMatch("firmware file name", "R21A-A-V010SP13RC181024R16900-CN-B_250K-Release-OTA-97B6C6C59241976086FABDC41472150C.bfu"),
       },
   })
   ```

   To help with maintenance, _most_ rules should be uniform, so build the regex
   with one of these `rulebuilder` helpers:

   - `Token(pattern)` for a credential distinctive enough to stand alone. It
     adds the standard token boundaries. Pulumi's API token has the prefix
     `pul-`, which is unique enough for `Token`.
   - `Assignment(names, pattern)` for a credential that is only recognizable
     next to a name, such as `BEAMER_TOKEN = "b_..."`. Beamer's `b_` prefix is
     not unique enough on its own. Names are case-insensitive regex fragments
     and should match the rule's `Keywords`: both tell Betterleaks "_at least
     one of these strings must be present to be considered a leak_".
   - `ProviderAssignment(names, pattern)` for a provider's only credential of
     this shape. It is `Assignment` that also finds the credential in a field
     such as `api_key` or `token` inside a call, object, or config block named
     for the provider: `BeamerClient(api_key="b_...")`, a `beamer:` YAML block,
     a `[beamer]` table, or `provider "beamer" {...}`. Here names must name the
     provider, not a field. Keep `Assignment` for component rules and sibling
     rules whose values share a shape. Most rules need no options:
     - `WithFields("api key")` accepts only the listed fields, in provider
       scopes and after the provider name: `PINECONE_API_KEY=...` and
       `Pinecone(api_key="...")` match, `PINECONE_PROJECT_ID=...` does not. Write
       field names as words separated by spaces; `"api key"` also matches
       `apiKey`, `API_KEY`, `api-key`, and `api.key`.
     - `WithAssignmentAliases("CO_API_KEY")` adds a direct assignment name that
       does not contain the provider's name. It does not open a provider scope.
       Add the alias to the rule's `Keywords` so it matches on its own.
   - `URLQueryParam(domains, params, pattern, within)` for a credential in a URL
     query parameter on a provider's domain, such as
     `https://api.maptiler.com/maps?key=...`.
   - `Subdomain(domains...)` for a component rule that finds a customer's hostname,
     such as `example.us.auth0.com` for `auth0.com`. Set `SkipReport: true` on
     the rule. It captures only the hostname, so add `https://` in
     `ValidateExpr` and use `FilterExpr` for any provider-specific limits on the
     subdomain.

   > **Tip:** Adding an OAuth client ID and client secret? Use
   > `rulebuilder.OAuthApp`, which builds both rules and pairs them for you. See
   > [OAuth client pairs](#oauth-client-pairs).

   A leading `(?i)` makes the pattern case-insensitive. If a token's prefix has
   more than `3` characters then you could probably get away with `Token`.
   Write a raw `Regex` only when no helper fits.

   The helpers are tested once across common assignment syntaxes (env files,
   JSON, YAML, source code), so a rule's tests only need to prove its format:

   - `Match(name, input, secret)`: `input` must produce exactly one finding,
     `secret`.
   - `NoMatch(name, input)`: `input` must produce no findings.
   - `MatchComponent` and `NoMatchComponent` do the same for a `SkipReport`
     component rule, whose matches are never reported on their own.
   - `Validation(name, response, outcome)`: `ValidateExpr` must turn `response`
     into `outcome`. See [testing validation](#testing-validation).

   Name each test for what it checks, such as "wrong prefix" or "placeholder",
   and use literal values rather than generated ones. For expected component
   sets, named captures, or paths, write a `config.RuleTest` literal; see
   [rule tests](../docs/config.md#check-a-config-and-its-rule-tests).

2. If you want to include filters like entropy checking, attribute filtering, or
   token efficiency filtering, set the rule's `FilterExpr` field. A filter that
   returns `true` discards the match. See [filtering](../docs/config.md#filtering).

   ```golang
   FilterExpr: `entropy(finding["secret"]) <= 3.5 || failsTokenEfficiency(finding["secret"])`,
   ```

3. Betterleaks supports secrets validation, or liveness checking, so we expect
   new rules to have validation logic. Set the rule's `ValidateExpr` field. If one
   `GET` request can check the credential, use `rulebuilder.HTTPCheck`:

   ```golang
   // https://docs.acme.com/api/errors
   ValidateExpr: rulebuilder.HTTPCheck(rulebuilder.Check{
       URL:     "https://api.acme.com/v1/me",
       Headers: rulebuilder.Headers{"Authorization": "Bearer {secret}"},
       Responses: rulebuilder.Responses{
           200: rulebuilder.Conditions{rulebuilder.JSONHas("user.id"): rulebuilder.Valid},
           401: rulebuilder.Invalid,
           403: rulebuilder.Conditions{
               rulebuilder.BodyHas("key deleted"):   rulebuilder.Revoked,
               rulebuilder.BodyHas("missing scope"): rulebuilder.Valid.Because("Key lacks the profile scope"),
           },
       },
   }),
   ```

   See [checking a credential with one request](#checking-a-credential-with-one-request)
   for every option. When `HTTPCheck` doesn't fit, write the Expr yourself. The
   result object is closed: return `result`, an optional `reason`, and put public
   evidence under `metadata`. See
   [validation and credential analysis](../docs/config.md#validation-and-credential-analysis).

   ```golang
   ValidateExpr: `let r = http.get("https://api.github.com/app", {
       "Accept": "application/vnd.github+json",
       "Authorization": "Bearer " + finding["secret"]
     });
   r.status == 200 && (r.json?.slug ?? "") != "" ? {
       "result": "valid",
       "metadata": {
         "slug": r.json?.slug ?? "",
         "name": r.json?.name ?? ""
       }
     } : r.status in [401, 403] ? {
       "result": "invalid",
       "reason": "Unauthorized"
     } : validate.unknown(r)`,
   ```

   Multipart rules set `Components` on `config.Rule`. Validation expressions
   read the primary rule's named groups from `finding["captures"]`, component
   secrets from `components["rule-id"]?.secret ?? ""`, and component named
   groups from `components["rule-id"]?.captures?.group ?? ""`.

4. When the provider exposes identity, scope, or permission information, add an
   `AnalyzeExpr`. Read the JSON response validation received from
   `validation.json`; do not repeat a provider request merely to obtain data
   validation already had. If analysis needs something else, such as a response
   header, a custom `ValidateExpr` can pass it in its reserved `analysis` object,
   read as `validation.analysis`.

   `validation.json` is the whole response, which can include tokens. Report only
   the fields you name, never the object itself.

   Keep analysis metadata focused on triage: credential ownership, actionable
   permissions, and affected resources. Omit empty/default values and routine
   provider settings that do not help assess or remediate the finding.

   Analyzers return `identity`, `capabilities`, and `metadata`, all optional.
   Validation and revocation export their `reason` and `metadata` as
   `analysis.status_reason` and `analysis.status_metadata`; enrichment exports
   its evidence as `analysis.metadata`. The maps remain separate.
   Put useful enrichment caveats in `metadata.notes`, an optional string array,
   and omit routine prose. The runtime reserves `metadata.analysis_error` for
   enrichment failures. See the [result contract](../docs/config.md#validation-and-credential-analysis).

### Checking a credential with one request

`rulebuilder.HTTPCheck` writes the validation expression for one `GET` request.
You describe the request and what each response means.

| `Check` field | Required | What it does |
| --- | --- | --- |
| `URL` | yes | An `https://` URL with a fixed host. Placeholder values are escaped for you. |
| `Headers` | see below | Header names and values. `Accept` is `application/json` unless you set it. |
| `BasicAuth` | see below | A `"user:password"` pair, sent as an `Authorization: Basic` header. |
| `Responses` | yes | What each HTTP status means. |

**Sending the credential.** `URL`, `Headers` and `BasicAuth` accept two
placeholders: `{secret}`, and `{rule-id}` for a rule listed in `Components`. At
least one of the three must use `{secret}`. No request is sent until every
placeholder has a value.

| The provider wants | Write |
| --- | --- |
| A bearer token | `Headers: rulebuilder.Headers{"Authorization": "Bearer {secret}"}` |
| Its own header | `Headers: rulebuilder.Headers{"X-Api-Key": "{secret}"}` |
| A username and password | `BasicAuth: "{acme-username}:{secret}"` |
| The key as the Basic username | `BasicAuth: "{secret}:"` |
| A URL parameter | `URL: "https://api.acme.com/me?api_key={secret}"` |

`{acme-username}` is the ID of a second rule, which finds the value near the
secret. Mark that rule `SkipReport: true` and list it in this one, as
`rules/clickhouse.go` does:

```golang
Components: []config.Component{{RuleID: "acme-username"}},
```

When the username isn't found, the secret isn't reported. Add `Optional: true` to
report it anyway, with the result `needs_validation`.

**Reading the response.** Each status maps to `Valid`, `Invalid` or `Revoked`.
`.Because("...")` sets the reason shown in the report; `Invalid` says
"Unauthorized" by default. A status you don't list is `unknown`.

If the status alone doesn't decide the result, map it to `Conditions`, each with
an outcome:

| Condition | Matches when |
| --- | --- |
| `BodyHas("missing scope")` | The body contains the text, matching case. With several texts, it must contain all of them. For text with quotes, use backticks: `` BodyHas(`"user_id"`) ``. |
| `JSONHas("user.id")` | The JSON field exists and has a value. `null` and empty text (`""`) don't count. An empty list does, because a working key may simply have no projects. With several paths, all of them must have a value. |
| `JSONEquals("active", true)` | The JSON field is exactly this value: text, a number, `true` or `false`. Here, `false` doesn't match, and neither does the text `"true"`. |
| `Otherwise` | No other condition matches. |

- You're looking for evidence that the key works, not checking the response's
  format. `JSONHas("projects")` is enough for an endpoint that lists projects, even
  if the list is empty, and `BodyHas("Unauthenticated")` is enough for an error
  inside a list. Don't write the Expr by hand to check types.
- Separate conditions are alternatives: any one of them gives its outcome. To
  require several things, pass them to one condition, as in
  `JSONHas("user.id", "user.email")`.
- A path names nested object fields, separated by dots. It can't go into a list.
- A missing field, or a response that isn't a JSON object, never matches and never
  causes an error.
- Every condition is checked, so order never matters. If two with different
  outcomes match, the result is `unknown`.
- If none match, the result is `unknown`. Add `Otherwise` only if the status is
  enough on its own: it also applies to an unexpected answer, such as a firewall's
  error page.

**Choosing outcomes.** Take them from the provider's docs or from responses you
have seen, and link the docs in a comment. Don't guess.

- A 200 alone is often not enough. Check for something only a working credential
  returns.
- A 403 often means a working key without permission. Make it `Invalid` only if
  the provider rejects bad keys that way.
- Leave out 429 and 5xx unless the body proves something about the credential, such
  as a 429 saying that its account has no balance. The status alone never does.

**Reporting the owner.** `HTTPCheck` only decides whether the credential works. To
report who owns it, add an `AnalyzeExpr` that reads the same response from
`validation.json`:

```golang
AnalyzeExpr: `{
  "identity": {
    "id": validation.json?.user?.id,
    "email": validation.json?.user?.email,
    "account": {"id": validation.json?.user?.org_id}
  }
}`,
```

You don't need to check types. A number is reported as text, and a field that is
missing or has any other type is left out. Don't wrap a value in `string(...)`, which
writes 1140645 as `1.140645e+06`. See step 4 above for permissions and metadata.

**When to write the Expr yourself:** a `POST`, more than one request, a signed
request, a host taken from another value, a condition these helpers can't express,
a value from a response header, or `metadata` in the validation result.
If the provider has several regions, a key from one may be rejected by another,
so return `invalid` only when every region rejects it.

A mistake in a check, such as a mistyped placeholder, fails the rule tests with a
message that says how to fix it.

### Testing validation

Add `Validation` tests to the rule's `Tests`, after the detection tests. Each one
gives a response and the outcome it must produce:

```golang
Tests: []config.RuleTest{
    rulebuilder.Match("env file", `ACME_API_KEY=acme_Zx8kQ2mP4vR7`, "acme_Zx8kQ2mP4vR7"),

    rulebuilder.Validation("active key", rulebuilder.MockResponse{Status: 200, Body: `{"user": {"id": "u1"}}`}, rulebuilder.Valid),
    rulebuilder.Validation("no user ID", rulebuilder.MockResponse{Status: 200, Body: `{}`}, rulebuilder.Unknown),
    rulebuilder.Validation("unauthorized", rulebuilder.MockResponse{Status: 401}, rulebuilder.Invalid),
    rulebuilder.Validation("deleted key", rulebuilder.MockResponse{Status: 403, Body: `{"error": "key deleted"}`}, rulebuilder.Revoked),
},
```

`MockResponse` has a `Status`, `Headers` and a `Body`. The body is plain text; JSON
is parsed as it is in a scan. Nothing is sent to the provider, and the secret and
any components are placeholders such as `test-secret`.

Write one test for:

- every status the check lists
- every condition, including `Otherwise`
- a response that matches no condition, if the status has no `Otherwise`. Its
  outcome is `Unknown`.

You don't need to test a 429 or 500 that the check doesn't list. `TestRules` sends
both, with no body, to every rule that has a `Validation` test, and expects
`unknown`.

Name each test for the situation, such as "deleted key", not the status code. Leave
`Body` out when the outcome doesn't depend on it, and otherwise include only what the
condition reads.

When you convert an existing rule to `HTTPCheck`, test only what its old expression
already did. Don't add statuses or responses from the provider's docs in the same
change.

The reason must match exactly, but the usual ones are filled in for you. `Invalid`
expects "Unauthorized", and `Unknown` expects the reason `validate.unknown` gives,
such as "HTTP 200". Use `.Because("...")` for any other reason, or
`Invalid.Because("")` for a handwritten expression that gives none.

These tests also work for a handwritten `ValidateExpr` that sends one request. Use
`rules/analysis_test.go` for one that sends several, sends none, or reads part of
the secret itself, and to test the request or an `AnalyzeExpr`.

### OAuth client pairs

Many providers issue an OAuth client ID and client secret that have no
distinctive prefix. To detect a pair like that, declare a `rulebuilder.OAuthApp`
instead of writing two rules by hand. Run `make newrule NAME={provider} KIND=oauth`
to create a starter file.

From one declaration, `OAuthApp` builds two rules:

- a **client ID** rule. It is a `SkipReport` component, so an ID is never
  reported on its own.
- a **client secret** rule. It is always reported. If the ID is found within
  5 lines of the secret, the ID is attached to the finding and validation can
  run. If not, the secret is still reported, with the result `needs_validation`.

Here is a complete rule, from `rules/discord.go`:

```golang
var _ = rulebuilder.Add(rulebuilder.OAuthApp{
    Keywords:     []string{"discord"},
    ClientID:     rulebuilder.OAuthValue{ID: "discord-client-id", Pattern: `[0-9]{18,19}`},
    ClientSecret: rulebuilder.OAuthValue{ID: "discord-client-secret", Pattern: `(?i)[a-z0-9=_\-]{32}`},
    ValidateExpr: rulebuilder.OAuthTokenCheck(rulebuilder.ClientSecretBasic, "https://discord.com/api/oauth2/token"),
    Tests: []config.RuleTest{
        rulebuilder.Pair("env file", "DISCORD_CLIENT_ID=177918506041298415\nDISCORD_CLIENT_SECRET=ki=bm50nvcz3-wjwuth1tchax6992fd-",
            "177918506041298415", "ki=bm50nvcz3-wjwuth1tchax6992fd-"),
    },
}.Rules()...)
```

You don't write field names, boundaries, pairing, or confidence yourself. The
builder already recognizes common SDK and framework spellings such as
`DISCORD_CLIENT_SECRET`, `discordClientId`, `AUTH_DISCORD_ID`,
`DISCORD_SANDBOX_SECRET`, a `discord:` YAML block containing `client_id:`, and
`Discord(client_secret="...")`. Matching is usually the easy part: most of the
work is [validation](#validating-the-pair), because few providers answer
exactly as the OAuth spec says.

Don't use `OAuthApp` when the client ID alone identifies the provider and the
secret often sits in a plain `client_secret` field. `OAuthApp` reports a secret
only when something names the provider, so it would miss those pairs. Write two
rules that require the ID instead, as `rules/github.go` does.

#### How values are matched

There are two ways a value can be found:

- **By name (the default).** A value with no unique prefix is matched only
  where one of the `Keywords` labels it, for example `ZOOM_CLIENT_SECRET=...`,
  or `client_secret: ...` inside a `zoom:` block. A random 32-character string
  elsewhere is ignored. The rule's confidence is `medium`.
- **By prefix.** If the provider documents a prefix unique to that value, such
  as Canva's `cnvca`, list it in `PrefixKeywords`. The value is then matched
  anywhere, like a `Token` rule, even with no name nearby. The secret's
  confidence is `high`.

The ID and secret are independent: a prefixed secret can still pair with an
unprefixed ID that is found by name.

If a provider has two formats for the same value, declare a second `OAuthApp`
with new rule IDs, because a `Pattern` with `PrefixKeywords` can't also have an
unprefixed branch. For example, `rules/linkedin.go` adds
`linkedin-client-secret.2` for its `WPL_AP1.` secrets. Both apps can share one
validation expression. If both secret patterns can match the same value, each
app reports it, as with the two formats in `rules/twitter.go`.

#### `OAuthApp` fields

| Field | Required | What it does |
| --- | --- | --- |
| `Keywords` | yes | The names the provider goes by, in lowercase: `[]string{"facebook", "fb"}`. The first one is the provider's name: one word, 3 or more letters or digits. Separate the words of a multi-word name with spaces. `"zoho crm"` also matches `ZOHO_CRM`, `zoho-crm`, and `ZohoCrm`. |
| `ClientID` | yes | The client ID. See [`OAuthValue` fields](#oauthvalue-fields). |
| `ClientSecret` | yes | The client secret. See [`OAuthValue` fields](#oauthvalue-fields). |
| `ValidateExpr` | no | The secret rule's validation. See [Validating the pair](#validating-the-pair). |
| `AnalyzeExpr` | no | The secret rule's analysis. It requires a custom `ValidateExpr`, because `OAuthTokenCheck` never receives a token to analyze. |
| `Tests` | yes | At least one `Pair`. See [Testing the pair](#testing-the-pair). |

#### `OAuthValue` fields

`ClientID` and `ClientSecret` are both `OAuthValue`s. Only `ID` and `Pattern`
are required.

| Field | What it does |
| --- | --- |
| `ID` | The rule ID, such as `zoom-client-secret`. Required. |
| `Pattern` | Only the value's shape, such as `[A-Za-z0-9]{32}`. Required. Don't add a capture group, use a `rulebuilder` helper, or match field names, because the builder adds those. Use `(?:...)` for grouping. A leading `(?i)` makes it case-insensitive. |
| `PrefixKeywords` | The value's documented prefix, unique to this credential: `[]string{"cnvca"}`. Every branch of `Pattern` must start with one of them. They become the keywords of this value's rule only. |
| `ExtraFields` | Field names the provider uses in addition to the built-in ones, written as words separated by spaces. Dropbox calls its client id `key`, so `ExtraFields: []string{"key"}` matches `DROPBOX_KEY` and a `key` field in a Dropbox block. Not allowed with `PrefixKeywords`. |
| `Aliases` | Whole variable names for this value that don't contain a keyword, written as words separated by spaces. Adobe's SDK samples read `PDF_SERVICES_CLIENT_ID`, so the alias is `"pdf services client id"`. Aliases match direct assignments only, and add their own keywords. Not allowed with `PrefixKeywords`. |
| `Description` | Overrides the default description. The defaults use the first keyword, capitalized (`"zoom"` becomes "Zoom"). Set this on the secret only when the default reads wrong, such as "Ebay" for eBay. Capitalization inside a name ("Github", "Paypal") isn't a reason to override it. |
| `Confidence` | Overrides the secret's confidence (`medium`, or `high` with `PrefixKeywords`). It can't be set on `ClientID`, because the ID is never reported. |
| `FilterExpr` | Replaces the default filter, which is `MinEntropy(2.5)` for the ID and `MinEntropy(3.5)` for the secret. Use it for short or low-entropy formats, such as `rulebuilder.MinEntropyAndTokenEfficiency`. |

The built-in field names already cover `client id`, `app id`, `app key`,
`consumer key`, `client secret`, `app secret`, `consumer secret`,
`api secret`, and `secret key`. They also accept qualifiers such as `oauth` or
`sdk`, and environment words such as `sandbox` or `prod`. Add
`ExtraFields` only for names the provider uses beyond these, and cite where
the provider uses them.

#### Validating the pair

`ValidateExpr` works as it does on any rule. The variables `client_id` and
`client_secret` are already set. Validation runs only when both values were
found; otherwise the result is `needs_validation`. If the expression reads
another rule as `components["rule-id"]`, such as an Auth0 tenant domain or a
Finicity App Key, that rule is attached to the secret as an optional
component.

Base validation on responses you have seen from the provider, with at least
one working pair and one wrong secret. Record each one in a comment above the
expression, with its status and body:

```golang
// Valid: 400, `{"error": "invalid_grant", ...}`
// Invalid: 401, `{"error": "invalid_client"}`
```

Then use one of two approaches.

**`rulebuilder.OAuthTokenCheck(auth, tokenURL)`**, when the provider answers
exactly as RFC 6749 describes. Adobe, Discord, eBay and GitLab use it.

- `auth` is `rulebuilder.ClientSecretBasic` (an `Authorization: Basic`
  header) or `rulebuilder.ClientSecretPost` (form fields). Copy it from
  `token_endpoint_auth_methods_supported` in the provider's discovery
  document, or from its token endpoint docs.
- It sends one request with an authorization code that can't exist, so no
  token is issued. HTTP 429 and 5xx mean unknown. Otherwise
  `invalid_grant` or `unauthorized_client` means valid, `invalid_client`
  means invalid, and anything else means unknown. Use it only if the
  responses you recorded are exactly these.
- If the provider can be self-managed, add
  `rulebuilder.WithBaseURLEnv("GITLAB_BASE_URL")` with the variable the
  provider's other rules read. Users who set it and pass
  `--provider-env-vars GITLAB_BASE_URL` are checked against their own
  instance; everyone else gets `tokenURL`. See `rules/gitlab.go`.

**A custom expression**, for everything else. Most providers need one:
they use their own error codes (Linear's `invalid_secret`), use one code for
several outcomes (Zoom, Lark), report errors with HTTP 200 (Zoho), or have
separate environments or regions. Declare it as a constant named for the
provider, such as `canvaClientSecretValidateExpr`, above the `OAuthApp`, with
the responses in its comment. Then:

- Treat HTTP 429 and 5xx as unknown.
- Match the status and the provider's error code together. When the code has
  more than one cause, match the message too, such as Zoom's `reason` or X's
  `error_description`. Anything you haven't seen is unknown, so a reworded
  message can never mark a pair valid or invalid by mistake.
- Prefer a request that can't issue a token: an authorization code that can't
  exist (`rulebuilder.OAuthProbeBody`), a refresh token that can't exist
  (`rules/twitter.go`), a missing scope (`rules/zoho.go`), a fake audience
  (`rules/auth0.go`), or a read-only call (`rules/facebook.go`).
- When a pair belongs to one of several environments or regions, try each in
  turn. It's valid if any accepts it and invalid only if every one rejects it;
  an unexpected answer from any of them makes it unknown. See
  `rules/plaid.go` and `rules/ramp.go` (two environments) and
  `rules/zoho.go` (every data center).
- Decide what states such as a disabled or deleted app mean for each
  provider, and say why in the comment. A disabled Zoom app is valid because
  it can be turned back on; a LinkedIn app being deleted is invalid.
- A host taken from the scanned file must be limited to the provider's own
  domain, in the component's regex and again in the expression. Otherwise
  return `needs_validation`. See `rules/auth0.go`.

#### When validation has to issue a token

Some providers have no request that checks the pair without issuing a token.
Aikido, Finicity, Lark, PayPal and Wiz are examples. If so:

- Never return the token in the result.
- Say in the comment that a working pair gets a token, and why there's no
  alternative.
- Add the secret rule to `oauthClientCredentials` in
  `rules/oauth_validation_test.go`, with any form fields that stop a token
  being issued, such as Auth0's fake `audience` or Zoho's empty `scope`. The
  tests fail any validator that sends `grant_type=client_credentials`, in
  the body or the URL, without an entry. They can't see a grant inside a JSON
  body, as Finicity and Lark send, so reviewers check those by hand.

#### Testing the pair

Add tests to `Tests` like on any rule, plus at least one `Pair`:

- `Pair(name, input, id, secret)` expects `input` to report `secret`, with
  `id` attached. The builder also checks that the ID rule matches `id`.
- `Match` and `NoMatch` test the secret rule. For example, use `Match` for a
  secret found alone, and `NoMatch` for a look-alike name the rule must
  ignore.
- `MatchComponent` and `NoMatchComponent` test the ID rule. Give them names
  that differ from your `Pair` names.

Use synthetic values in the real format, and the variable names from the
provider's own docs. Never commit real credentials, even ones you used to
record responses.

Test validation in `TestOAuthValidation` in `rules/oauth_validation_test.go`.
Add a case for each response in your comment, plus unknown cases for a near
miss (the same code with another message, or on another status) and a 5xx.
Each case lists the responses in the order the requests are sent; give the
first one its URL to check the endpoint. Every rule with validation also gets
a "no client ID" case automatically, which checks the expression compiles
and returns `needs_validation`.

`TestOAuthConventions` also checks every `OAuthApp` against common framework
conventions and look-alike trap names. If it fails, follow the `fix:` line in
the message. Don't add an `oauthConventionSkips` entry, or loosen a
`FilterExpr` to make it pass, without a reviewer's approval.

`Rules()` panics with the setting and a fix if a declaration is wrong. For
example, it panics for a capture group in `Pattern`, or for `ExtraFields`
set together with `PrefixKeywords`.

### Provider safety for validation and analysis

Validation and analysis run against real provider APIs. Be polite:

- Target five or fewer analysis requests per credential. Reuse
  `validation.json` or `validation.analysis` whenever possible.
- Prefer `GET` for validation. Use `POST` only when it is non-stateful and
  cannot create or modify provider resources.
- Avoid broad resource enumeration and unbounded pagination.
- Document the endpoints used. For a handwritten expression, tests should verify
  request methods, paths, and counts with an injected HTTP transport. `HTTPCheck`
  always sends one `GET`, so its rules need only
  [`Validation` tests](#testing-validation).

If a provider cannot be checked safely, omit validation or analysis.

Credential revocation belongs exclusively in a rule's optional `RevokeExpr`
(`revoke` in TOML). Only the `revoke` command executes it; do not put revocation
requests in validation or analysis expressions. Test lookup-then-revoke workflows
with a local HTTP server, including failed lookups, missing IDs, request limits,
and evidence confirming invalidation. Return `revoked` only when invalidation is
confirmed; an asynchronous acceptance response alone is `unknown`. See the
[revocation contract](../docs/config.md#explicit-credential-revocation).

5. Run your provider's tests while you iterate, then regenerate the default
   config:

   ```sh
   go test ./rules -run 'TestRules/beamer|TestCompile'
   make config
   ```

   `TestCompile` checks that every expression compiles. `make config` runs every
   rule test, then `go generate ./rules`. It also checks that each rule still
   reports its secrets with every rule active, so a new rule can't hide an
   existing one.

6. Check out your new rules in `config/betterleaks.toml`, commit it together
   with your `rules/` file, and open a PR. CI fails if the generated config is
   out of date. If `config/betterleaks.toml` conflicts with another change,
   don't merge it by hand: run `make config` and commit the result.
