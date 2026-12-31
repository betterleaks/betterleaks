package rulebuilder

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Check describes one GET request and what its responses say about the secret.
// HTTPCheck turns it into a ValidateExpr.
//
// URL, Headers and BasicAuth may contain two placeholders: {secret}, and
// {rule-id} for the value of a rule listed in Components.
type Check struct {
	// URL is an https URL with a fixed host. Placeholder values are escaped.
	URL string
	// Headers are the request headers. Accept is application/json unless set.
	Headers Headers
	// BasicAuth is a "user:password" pair to send as an Authorization: Basic
	// header.
	BasicAuth string
	// Responses gives the meaning of each status. Any other status is unknown.
	Responses Responses
}

// Headers maps a header name to its value.
type Headers map[string]string

// Responses maps an HTTP status to an outcome, or to Conditions if the status
// alone doesn't decide it.
type Responses map[int]Response

// Response is an Outcome or Conditions.
type Response interface {
	branch(b *checkBuilder, status int) checkBranch
}

// Outcome is what a response says about the secret.
type Outcome struct {
	result, reason string
}

// The outcomes a response can have. Unknown is only for Validation tests, because
// HTTPCheck already gives it to every response that isn't listed.
var (
	Valid   = Outcome{result: "valid"}
	Invalid = Outcome{result: "invalid", reason: "Unauthorized"}
	Revoked = Outcome{result: "revoked"}
	Unknown = Outcome{result: "unknown"}
)

// Because returns the outcome with the reason shown in reports.
func (o Outcome) Because(reason string) Outcome {
	o.reason = reason
	return o
}

// Conditions maps conditions on the response to outcomes. Every condition is
// checked, so their order never matters. If conditions with different outcomes
// match, the result is unknown. If none match, it is the Otherwise outcome, or
// unknown without one.
type Conditions map[Condition]Outcome

// Condition is a BodyHas, JSONHas or JSONEquals condition, or Otherwise.
type Condition interface {
	expr() string
}

// condition is used through a pointer so that repeating one in a Conditions
// literal keeps both entries, and HTTPCheck can reject it. Equal map keys would
// silently keep only the last.
type condition struct {
	text string
}

func (c *condition) expr() string { return c.text }

type otherwise string

func (o otherwise) expr() string { return string(o) }

// Otherwise is the Conditions key for a response that matches no condition. It
// also covers responses nobody expected, such as a firewall's error page, so
// leave it out unless the status alone supports its outcome.
const Otherwise otherwise = "otherwise"

// BodyHas matches a response body that contains every text, matching case.
func BodyHas(texts ...string) Condition {
	if len(texts) == 0 || slices.Contains(texts, "") {
		panic("rulebuilder.BodyHas: needs text to look for")
	}
	terms := make([]string, len(texts))
	for i, text := range texts {
		terms[i] = "r.body contains " + strconv.Quote(text)
	}
	return &condition{strings.Join(terms, " && ")}
}

// JSONHas matches a JSON response in which every path, such as "user.id", has a
// value of any type other than null or "". An empty list or object is a value.
func JSONHas(paths ...string) Condition {
	if len(paths) == 0 {
		panic("rulebuilder.JSONHas: needs a path such as \"user.id\"")
	}
	var terms []string
	for _, path := range paths {
		isObject, value, err := jsonPath(path)
		if err != nil {
			panic("rulebuilder.JSONHas: " + err.Error())
		}
		terms = appendNew(appendNew(terms, isObject...), value+` not in [nil, ""]`)
	}
	return &condition{strings.Join(terms, " && ")}
}

// JSONEquals matches a JSON response in which path, such as "user.active", is
// value: a string, bool or number.
func JSONEquals(path string, value any) Condition {
	terms, field, err := jsonPath(path)
	if err != nil {
		panic("rulebuilder.JSONEquals: " + err.Error())
	}
	var literal string
	switch v := value.(type) {
	case string:
		literal = strconv.Quote(v)
	case bool, int, float64:
		literal = fmt.Sprint(v)
	default:
		panic(fmt.Sprintf("rulebuilder.JSONEquals(%q): value must be a string, bool or number, not %T", path, value))
	}
	return &condition{strings.Join(append(terms, field+" == "+literal), " && ")}
}

// HTTPCheck returns the ValidateExpr for check. It panics, naming the fix, if
// the check is incomplete or contradicts itself.
//
// If a component used as a placeholder is missing, the result is
// needs_validation and no request is sent.
//
// An AnalyzeExpr reads the JSON response as validation.json.
//
// A provider that needs a POST, several requests, a signed request, a host
// taken from another value, metadata in the validation result, or any other
// condition needs a custom ValidateExpr.
func HTTPCheck(check Check) string {
	b := &checkBuilder{url: check.URL}
	request := b.request(check)
	if !b.usesSecret {
		b.fail("nothing sends the secret; put {secret} in Headers, BasicAuth or URL")
	}
	expr := "let r = " + request + ";\n" + b.responses(check.Responses)
	if len(b.components) > 0 {
		var guard strings.Builder
		for _, id := range b.components {
			guard.WriteString(`(components[` + strconv.Quote(id) + `]?.secret ?? "") == "" ? ` + oauthNeedsValue(id) + " :\n")
		}
		expr = guard.String() + "(\n" + expr + "\n)"
	}
	httpCheckComponents[expr] = b.components
	return expr
}

// httpCheckComponents records the components each expression HTTPCheck returned
// reads, so checkRule can tell a mistyped placeholder from a component.
var httpCheckComponents = map[string][]string{}

// checkBuilder renders one Check.
type checkBuilder struct {
	url        string
	components []string
	usesSecret bool
	hasValid   bool
}

func (b *checkBuilder) fail(format string, args ...any) {
	panic(fmt.Sprintf("rulebuilder.HTTPCheck(%q): ", b.url) + fmt.Sprintf(format, args...))
}

// request renders the http.get call.
func (b *checkBuilder) request(check Check) string {
	host, isHTTPS := strings.CutPrefix(check.URL, "https://")
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if isHTTPS && strings.ContainsAny(host, "{}") {
		b.fail("URL must have a fixed host, so a scanned value can't choose where the secret is sent; a tenant host needs a custom ValidateExpr")
	}
	urlExpr := b.template("URL", check.URL, func(before, value string) string {
		escaped := "strings.urlQueryEscape(" + value + ")"
		if !strings.Contains(before, "?") {
			// Only a query may write a space as "+".
			escaped = `replace(` + escaped + `, "+", "%20")`
		}
		return escaped
	})
	if err := checkFixedURL(placeholderPattern.ReplaceAllString(check.URL, "x")); err != nil {
		b.fail("URL %v", err)
	}

	verbatim := func(_, value string) string { return value }
	names := map[string]string{}
	headers := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(check.Headers)) {
		if !headerNamePattern.MatchString(name) {
			b.fail("Headers: %q is not a header name", name)
		}
		lower := strings.ToLower(name)
		if previous, ok := names[lower]; ok {
			b.fail("Headers: %q and %q are the same header", previous, name)
		}
		names[lower] = name
		headers[name] = b.template("Headers: "+name, check.Headers[name], verbatim)
	}
	if _, ok := names["accept"]; !ok {
		headers["Accept"] = strconv.Quote("application/json")
	}
	if check.BasicAuth != "" {
		if previous, ok := names["authorization"]; ok {
			b.fail("BasicAuth sets the Authorization header; remove %q from Headers", previous)
		}
		if !strings.Contains(check.BasicAuth, ":") {
			b.fail(`BasicAuth must be "user:password"; without a password, end it with a colon, as in "{secret}:"`)
		}
		headers["Authorization"] = `"Basic " + base64.encode(bytes(` + b.template("BasicAuth", check.BasicAuth, verbatim) + `))`
	}

	lines := make([]string, 0, len(headers))
	for _, name := range slices.Sorted(maps.Keys(headers)) {
		lines = append(lines, "  "+strconv.Quote(name)+": "+headers[name])
	}
	return "http.get(" + urlExpr + ", {\n" + strings.Join(lines, ",\n") + "\n})"
}

// template renders text as an Expr string, passing the text before each
// placeholder and its value's expression through wrap.
func (b *checkBuilder) template(field, text string, wrap func(before, value string) string) string {
	var parts []string
	literal := func(s string) {
		if strings.ContainsAny(s, "{}") {
			b.fail("%s: unmatched brace in %q; write placeholders as {secret} or {rule-id}", field, text)
		}
		if s != "" {
			parts = append(parts, strconv.Quote(s))
		}
	}
	end := 0
	for _, m := range placeholderPattern.FindAllStringSubmatchIndex(text, -1) {
		literal(text[end:m[0]])
		end = m[1]
		name := text[m[2]:m[3]]
		value := `finding["secret"]`
		switch {
		case name == "secret":
			b.usesSecret = true
		case validRuleID(name):
			b.components = appendNew(b.components, name)
			value = `components[` + strconv.Quote(name) + `].secret`
		default:
			b.fail("%s: unknown placeholder {%s}; use {secret}, or {rule-id} for a rule listed in Components", field, name)
		}
		parts = append(parts, wrap(text[:m[0]], value))
	}
	literal(text[end:])
	if len(parts) == 0 {
		return `""`
	}
	return strings.Join(parts, " + ")
}

// checkBranch is one arm of the expression's status chain. condition is empty
// if the status alone selects it.
type checkBranch struct {
	condition, result string
}

// responses renders the status chain. Statuses with the same meaning share an
// arm. The arms are in status order, so the generated config is stable.
func (b *checkBuilder) responses(responses Responses) string {
	var order []checkBranch
	statuses := map[checkBranch][]string{}
	for _, status := range slices.Sorted(maps.Keys(responses)) {
		if status < 100 || status > 599 {
			b.fail("Responses: %d is not an HTTP status", status)
		}
		if responses[status] == nil {
			b.fail("Responses: %d has no outcome; use Valid, Invalid, Revoked or Conditions", status)
		}
		branch := responses[status].branch(b, status)
		if _, ok := statuses[branch]; !ok {
			order = append(order, branch)
		}
		statuses[branch] = append(statuses[branch], strconv.Itoa(status))
	}
	if !b.hasValid {
		b.fail("Responses: no response is Valid")
	}
	var chain strings.Builder
	for _, branch := range order {
		if codes := statuses[branch]; len(codes) == 1 {
			chain.WriteString("r.status == " + codes[0])
		} else {
			chain.WriteString("r.status in [" + strings.Join(codes, ", ") + "]")
		}
		if branch.condition != "" {
			chain.WriteString(" && " + branch.condition)
		}
		chain.WriteString(" ? " + branch.result + " :\n")
	}
	return chain.String() + "validate.unknown(r)"
}

func (o Outcome) branch(b *checkBuilder, status int) checkBranch {
	return checkBranch{result: b.outcome(status, o)}
}

func (c Conditions) branch(b *checkBuilder, status int) checkBranch {
	outcomes := map[string]Outcome{}
	fallback := "validate.unknown(r)"
	_, hasOtherwise := c[Otherwise]
	for condition, outcome := range c {
		if condition == nil {
			b.fail("Responses: %d has a nil condition", status)
		}
		if condition == Otherwise {
			fallback = b.outcome(status, outcome)
			continue
		}
		if _, ok := outcomes[condition.expr()]; ok {
			b.fail("Responses: %d lists the same condition twice: %s", status, condition.expr())
		}
		outcomes[condition.expr()] = outcome
	}
	conditions := slices.Sorted(maps.Keys(outcomes))
	if len(conditions) == 0 {
		b.fail("Responses: %d has no conditions; use the outcome on its own if the status decides it", status)
	}
	if len(conditions) == 1 && !hasOtherwise {
		return checkBranch{condition: conditions[0], result: b.outcome(status, outcomes[conditions[0]])}
	}

	// Bind every condition before choosing an outcome, so that a response
	// matching two different outcomes is noticed rather than decided by order.
	var block, choices strings.Builder
	block.WriteString("(\n")
	var results []string
	matched := map[string][]string{}
	for i, condition := range conditions {
		name := "when" + strconv.Itoa(i+1)
		outcome := outcomes[condition]
		block.WriteString("  let " + name + " = " + condition + ";\n")
		choices.WriteString("  " + name + " ? " + b.outcome(status, outcome) + " :\n")
		results = appendNew(results, outcome.result)
		matched[outcome.result] = append(matched[outcome.result], name)
	}
	var conflicts []string
	for i, first := range results {
		for _, second := range results[i+1:] {
			conflicts = append(conflicts, anyOf(matched[first])+" && "+anyOf(matched[second]))
		}
	}
	if len(conflicts) == 1 {
		block.WriteString("  " + conflicts[0] + " ? " + conflictResult + " :\n")
	} else if len(conflicts) > 1 {
		block.WriteString("  (" + strings.Join(conflicts, ") || (") + ") ? " + conflictResult + " :\n")
	}
	return checkBranch{result: block.String() + choices.String() + "  " + fallback + "\n)"}
}

const conflictResult = `{"result": "unknown", "reason": "Response matched conditions with different outcomes"}`

func anyOf(names []string) string {
	if len(names) == 1 {
		return names[0]
	}
	return "(" + strings.Join(names, " || ") + ")"
}

// outcome renders a result object.
func (b *checkBuilder) outcome(status int, o Outcome) string {
	if o.result == "" {
		b.fail("Responses: %d has an empty Outcome; use Valid, Invalid or Revoked", status)
	}
	if o.result == Unknown.result {
		b.fail("Responses: %d can't be Unknown; leave it out, because a response that isn't listed is already unknown", status)
	}
	object := `{"result": ` + strconv.Quote(o.result)
	if o.reason != "" {
		object += `, "reason": ` + strconv.Quote(o.reason)
	}
	if o.result == Valid.result {
		b.hasValid = true
	}
	return object + "}"
}

// jsonPath returns the expression that reads path from the response, and the
// checks that each parent is an object. Without them, Expr stops with an error
// on a list or text, which would hide that the response was merely unexpected.
func jsonPath(path string) ([]string, string, error) {
	if !jsonPathPattern.MatchString(path) {
		return nil, "", fmt.Errorf("%q is not a path of JSON object fields such as \"user.id\"; reading a list item needs a custom ValidateExpr", path)
	}
	var isObject []string
	value := "r.json"
	for _, name := range strings.Split(path, ".") {
		isObject = append(isObject, "type("+value+`) == "map"`)
		if strings.Contains(name, "-") {
			value += "[" + strconv.Quote(name) + "]"
		} else {
			value += "." + name
		}
	}
	return isObject, value, nil
}

var (
	// placeholderPattern matches any {...}, so that template can name one that
	// isn't {secret} or a rule ID.
	placeholderPattern = regexp.MustCompile(`\{([^{}]*)\}`)
	// headerNamePattern catches mistakes such as "X-Api-Key:". Some providers
	// use underscores, as in "access_token".
	headerNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	// jsonPathPattern matches object fields separated by dots: "user.org-id".
	jsonPathPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*$`)
)
