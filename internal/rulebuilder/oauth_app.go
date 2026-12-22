package rulebuilder

import (
	"cmp"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/confidence"
)

// OAuthApp declares an OAuth client ID and secret pair. Rules builds the
// client ID component rule and the client secret rule, wired together:
//
//	var _ = rulebuilder.Add(rulebuilder.OAuthApp{...}.Rules()...)
//
// Everything that is the same for every provider is built in: field names,
// framework conventions, pairing and the scope matching. See
// .github/CONTRIBUTING.md#oauth-client-pairs.
type OAuthApp struct {
	// Keywords are the names the provider goes by, in lowercase words
	// separated by spaces: "facebook", "fb", "linked in". A value without
	// PrefixKeywords is matched only when one of them labels it
	// (FACEBOOK_CLIENT_SECRET, facebook.Client(secret=...)), and its rule only
	// runs on text that contains one. Each word may be joined by any of
	// space, _, . and - or by nothing, so "linked in" also matches
	// LINKED_IN and linkedin. A two-character keyword ("fb") only starts
	// variable names. The first keyword is the provider's name; the default
	// descriptions use it capitalized ("paypal" gives "Paypal"), so set
	// Description where the provider spells its name otherwise.
	Keywords     []string
	ClientID     OAuthValue
	ClientSecret OAuthValue
	// ValidateExpr is the secret rule's ValidateExpr, as on config.Rule:
	// OAuthTokenCheck for a token endpoint that follows RFC 6749, or a custom
	// expression. It can use client_id and client_secret, and runs only when
	// the ID is found beside the secret; otherwise the result is
	// needs_validation. Another rule it reads as components["rule-id"] is
	// added as an optional component. Empty means no validation.
	ValidateExpr string
	// AnalyzeExpr is the secret rule's AnalyzeExpr. It needs a custom
	// ValidateExpr: OAuthTokenCheck never gets a token to analyze.
	AnalyzeExpr string
	// Tests need at least one Pair.
	Tests []config.RuleTest
}

// OAuthValue is a client ID or client secret. ID, Description, Confidence
// and FilterExpr are the rule's, as on config.Rule.
type OAuthValue struct {
	// ID is the rule ID. Required.
	ID string
	// Description is the rule's description. Empty means the default, built
	// from the first keyword, capitalized.
	Description string
	// Confidence is the client secret rule's confidence. Empty means medium,
	// or high with PrefixKeywords. The client ID is never reported, so it
	// can't be set there.
	Confidence string
	// Pattern is only the value's shape, such as `[a-z0-9]{32}`, without a
	// capture group. Field names and boundaries are built in, so it is never
	// a rulebuilder helper's result.
	Pattern string
	// PrefixKeywords are the value's documented prefix, unique to this
	// credential: ["p8e-"]. Each branch of Pattern must start with one. With
	// them the value is matched anywhere, like a Token rule, and they are
	// its rule's keywords.
	PrefixKeywords []string
	// ExtraFields add field names to the built-in ones (client id, app key,
	// consumer secret, ...), written as words separated by spaces. "key"
	// matches DROPBOX_KEY and a key field in a Dropbox scope; "sdk key"
	// matches ZOOM_SDK_KEY, ZOOM_MEETING_SDK_KEY and zoom.sdkKey. A value
	// with PrefixKeywords is matched anywhere, so it takes none.
	ExtraFields []string
	// Aliases are whole variable names for this value that don't start with
	// a keyword, written as words separated by spaces: "pdf services client
	// id" matches PDF_SERVICES_CLIENT_ID and pdfServicesClientId. They only
	// match direct assignments, take no fields or qualifiers, and add
	// their own keywords.
	Aliases []string
	// FilterExpr is the rule's FilterExpr. Empty means MinEntropy(2.5) for
	// the client ID and MinEntropy(3.5) for the secret; setting it replaces
	// that default.
	FilterExpr string
}

// oauthPairComponent stands for the client ID rule in a Pair's component
// set, until Rules knows the rule's ID.
const oauthPairComponent = "{client-id}"

// oauthWithin is how near the client ID and other components must be.
const oauthWithin = "5L"

// Pair is a test whose input must report secret with id attached as the
// client ID component. OAuthApp.Rules also expects the ID rule to match id.
func Pair(name, input, id, secret string) config.RuleTest {
	return config.RuleTest{Name: name, Input: input, Expect: []config.ExpectedFinding{
		{Secret: secret, ComponentSets: []map[string]string{{oauthPairComponent: id}}},
	}}
}

// pairValues returns a Pair's ID and secret.
func pairValues(test config.RuleTest) (id, secret string, ok bool) {
	if len(test.Expect) != 1 || len(test.Expect[0].ComponentSets) != 1 || len(test.Expect[0].ComponentSets[0]) != 1 || test.Mode != "" {
		return "", "", false
	}
	id, ok = test.Expect[0].ComponentSets[0][oauthPairComponent]
	return id, test.Expect[0].Secret, ok
}

// OAuthRuleSet describes the rules an OAuthApp built, for the conformance
// suite in rules/oauth_conventions_test.go.
type OAuthRuleSet struct {
	Keywords             []string // the OAuthApp's
	ClientIDRule         string
	ClientSecretRule     string
	ClientIDPrefixed     bool
	ClientSecretPrefixed bool
	// The first Pair test.
	PairInput, ClientID, ClientSecret string
}

var oauthRuleSets = map[string]OAuthRuleSet{}

// OAuthRuleSets returns every OAuthApp's rules, sorted by secret rule ID.
func OAuthRuleSets() []OAuthRuleSet {
	sets := make([]OAuthRuleSet, 0, len(oauthRuleSets))
	for _, set := range oauthRuleSets {
		sets = append(sets, set)
	}
	slices.SortFunc(sets, func(a, b OAuthRuleSet) int { return strings.Compare(a.ClientSecretRule, b.ClientSecretRule) })
	return sets
}

var (
	oauthProviderName = regexp.MustCompile(`^[a-z][a-z0-9]{2,}$`)
	// oauthKeyword is the word syntax of keywords: lowercase, as on every
	// rule.
	oauthKeyword = regexp.MustCompile(`^[a-z0-9]+(?: [a-z0-9]+)*$`)
	// oauthWords is the word syntax of extra fields and aliases.
	oauthWords = regexp.MustCompile(`^[A-Za-z0-9]+(?: [A-Za-z0-9]+)*$`)
)

// spacedWords is s written as lowercase words separated by single spaces,
// for an error message's suggested fix.
func spacedWords(s string) string {
	return strings.Join(oauthNameWords(s), " ")
}

// Rules returns the client ID rule and the client secret rule. It panics
// with the secret's rule ID, the setting and the fix if the declaration is
// wrong.
func (a OAuthApp) Rules() []config.Rule {
	name := a.ClientSecret.ID
	if name == "" && len(a.Keywords) != 0 {
		name = a.Keywords[0]
	}
	fail := func(setting, format string, args ...any) {
		if setting != "" {
			setting += " "
		}
		panic(fmt.Sprintf("rulebuilder.OAuthApp %q: %s%s", name, setting, fmt.Sprintf(format, args...)))
	}

	// An unfinished make newrule scaffold. Descriptions are derived, so
	// checkRule's TODO description check can't see it.
	if strings.Contains(a.ClientID.Pattern+a.ClientSecret.Pattern+a.ValidateExpr, "TODO") {
		fail("", "still has TODO placeholders; finish this make newrule scaffold or delete the file")
	}

	// Rule IDs (invariant 1).
	idRule, secretRule := a.ClientID.ID, a.ClientSecret.ID
	for setting, id := range map[string]string{"ClientID.ID": idRule, "ClientSecret.ID": secretRule} {
		if !validRuleID(id) {
			fail(setting, "%q must be set, in lowercase letters, digits, - and ., such as \"zoom-client-secret\"", id)
		}
	}
	if idRule == secretRule {
		fail("ClientSecret.ID", "%q is also the client ID's rule ID", secretRule)
	}

	// Rule settings (invariant 2).
	if a.ClientID.Confidence != "" {
		fail("ClientID.Confidence", "has no effect: the client ID is never reported, so remove it")
	}
	if c := a.ClientSecret.Confidence; c != "" && !confidence.Valid(c) {
		fail("ClientSecret.Confidence", "%q must be low, medium or high", c)
	}

	// Keywords (invariant 3).
	if len(a.Keywords) == 0 || !oauthProviderName.MatchString(a.Keywords[0]) {
		fail("Keywords", "must start with the provider's name, such as \"paypal\": one lowercase word of letters and digits, at least 3 long. Descriptions use it")
	}
	provider := strings.ToUpper(a.Keywords[0][:1]) + a.Keywords[0][1:]
	var names []string
	for i, keyword := range a.Keywords {
		if len(keyword) < 2 || !oauthKeyword.MatchString(keyword) {
			fail(fmt.Sprintf("Keywords[%d]", i), "%q must be lowercase words of letters and digits separated by spaces, at least 2 long; write %q", keyword, spacedWords(keyword))
		}
		names = appendNew(names, keyword)
	}

	// Patterns (invariants 4 and 5).
	idPrefixes := a.ClientID.check(fail, "ClientID")
	secretPrefixes := a.ClientSecret.check(fail, "ClientSecret")
	idPrefixed, secretPrefixed := len(idPrefixes) != 0, len(secretPrefixes) != 0

	// Extra fields and aliases (invariants 6 to 8).
	for role, value := range map[oauthRole]OAuthValue{oauthIDRole: a.ClientID, oauthSecretRole: a.ClientSecret} {
		if len(value.ExtraFields) != 0 && len(value.PrefixKeywords) != 0 {
			fail(role.String()+".ExtraFields", "has no effect: a value with PrefixKeywords is matched anywhere, so remove it")
		}
		for i, field := range value.ExtraFields {
			if !oauthWords.MatchString(field) {
				fail(fmt.Sprintf("%s.ExtraFields[%d]", role, i), "%q must be words of letters and digits separated by spaces; write %q", field, spacedWords(field))
			}
		}
	}
	idFields := a.ClientID.fieldSet(oauthIDRole)
	for _, field := range a.ClientSecret.fieldSet(oauthSecretRole) {
		if slices.Contains(idFields, field) {
			fail("ExtraFields", "%q is both a client ID and a client secret field; a field must name one of them", field)
		}
	}
	for role, value := range map[oauthRole]OAuthValue{oauthIDRole: a.ClientID, oauthSecretRole: a.ClientSecret} {
		for _, field := range normalizeFields(value.ExtraFields) {
			if slices.Contains(oauthTrapFields(role), field) {
				fail(role.String()+".ExtraFields", "%q is a trap name for this value (section 11.2); it usually names another credential", field)
			}
		}
	}
	idAliases := a.ClientID.aliases(fail, oauthIDRole, names)
	secretAliases := a.ClientSecret.aliases(fail, oauthSecretRole, names)
	for _, alias := range secretAliases {
		if slices.Contains(idAliases, alias) {
			fail("ClientSecret.Aliases", "%q is also a client ID alias; an alias must name one of them", alias)
		}
	}

	// Validation (invariant 9).
	var validate string
	var extraComponents []string
	if a.ValidateExpr != "" {
		if m := oauthBindingDeclaration.FindStringSubmatch(a.ValidateExpr); m != nil {
			fail("ValidateExpr", "declares %s, which is already set; use it as is", m[1])
		}
		validate = OAuthValidateExpr(idRule, a.ValidateExpr)
		for _, m := range oauthComponentRef.FindAllStringSubmatch(a.ValidateExpr, -1) {
			if m[1] != idRule && m[1] != secretRule {
				extraComponents = appendNew(extraComponents, m[1])
			}
		}
	}
	if a.AnalyzeExpr != "" && (a.ValidateExpr == "" || oauthTokenChecks[a.ValidateExpr]) {
		fail("AnalyzeExpr", "needs a custom ValidateExpr; OAuthTokenCheck never gets a token to analyze")
	}

	// Tests (invariant 10).
	var secretTests, idTests, pairIDTests []config.RuleTest
	set := OAuthRuleSet{
		Keywords: names, ClientIDRule: idRule, ClientSecretRule: secretRule,
		ClientIDPrefixed: idPrefixed, ClientSecretPrefixed: secretPrefixed,
	}
	for _, test := range a.Tests {
		id, secret, isPair := pairValues(test)
		switch {
		case isPair:
			if !fullMatch(a.ClientID.Pattern, id) {
				fail("Tests", "Pair %q: client ID %q doesn't match ClientID.Pattern", test.Name, id)
			}
			if !fullMatch(a.ClientSecret.Pattern, secret) {
				fail("Tests", "Pair %q: client secret %q doesn't match ClientSecret.Pattern", test.Name, secret)
			}
			test.Expect = []config.ExpectedFinding{{Secret: secret, ComponentSets: []map[string]string{{idRule: id}}}}
			secretTests = append(secretTests, test)
			pairIDTests = append(pairIDTests, MatchComponent(test.Name, test.Input, id))
			if set.PairInput == "" {
				set.PairInput, set.ClientID, set.ClientSecret = test.Input, id, secret
			}
		case test.Mode == "match":
			idTests = append(idTests, test)
		default:
			for _, expect := range test.Expect {
				for _, components := range expect.ComponentSets {
					if id, ok := components[oauthPairComponent]; ok {
						delete(components, oauthPairComponent)
						components[idRule] = id
					}
				}
			}
			secretTests = append(secretTests, test)
		}
	}
	if set.PairInput == "" {
		fail("Tests", "has no rulebuilder.Pair; add one with realistic values in the provider's documented variable names")
	}

	// Regexes and keywords.
	// A value's PrefixKeywords are its own rule's keywords and no other's.
	idRegex, idKeywords := Token(a.ClientID.Pattern), idPrefixes
	if !idPrefixed {
		// Beside a prefixed secret, the ID also matches a client ID field
		// with no provider name (CLIENT_ID=...). It is only ever reported
		// as that secret's component, within oauthWithin.
		idRegex = oauthValueRegex(oauthIDRole, names, a.ClientID.Pattern, a.ClientID.ExtraFields, idAliases, secretPrefixed)
		idKeywords = appendNew(oauthNameKeywords(names, oauthIDRole, a.ClientID.ExtraFields), oauthAliasKeywords(idAliases)...)
	}
	secretRegex, secretKeywords := Token(a.ClientSecret.Pattern), secretPrefixes
	if !secretPrefixed {
		secretRegex = oauthValueRegex(oauthSecretRole, names, a.ClientSecret.Pattern, a.ClientSecret.ExtraFields, secretAliases, false)
		secretKeywords = appendNew(oauthNameKeywords(names, oauthSecretRole, a.ClientSecret.ExtraFields), oauthAliasKeywords(secretAliases)...)
	}

	// A component rule runs beside its secret whatever its keywords, so the
	// secret's Pair test always checks the ID. The ID rule's own copy of a
	// Pair runs on keywords like any rule, so it is kept only for an input
	// that has one.
	var keyed []config.RuleTest
	for _, test := range pairIDTests {
		lower := strings.ToLower(test.Input)
		if slices.ContainsFunc(idKeywords, func(k string) bool { return strings.Contains(lower, k) }) {
			keyed = append(keyed, test)
		}
	}
	idTests = append(keyed, idTests...)

	secretConfidence := "medium"
	if secretPrefixed {
		secretConfidence = "high"
	}
	components := []config.Component{{RuleID: idRule, Optional: true, Within: oauthWithin}}
	for _, id := range extraComponents {
		components = append(components, config.Component{RuleID: id, Optional: true, Within: oauthWithin})
	}

	oauthRuleSets[secretRule] = set
	return []config.Rule{
		{
			ID:          idRule,
			Description: cmp.Or(a.ClientID.Description, provider+" OAuth client ID, used as a component of the "+secretRule+" rule."),
			Confidence:  "medium",
			Regex:       idRegex,
			Keywords:    shortestKeywords(idKeywords),
			SkipReport:  true,
			FilterExpr:  cmp.Or(a.ClientID.FilterExpr, MinEntropy(2.5)),
			Tests:       idTests,
		},
		{
			ID:           secretRule,
			Description:  cmp.Or(a.ClientSecret.Description, provider+" OAuth client secret, which may allow OAuth client authentication."),
			Confidence:   cmp.Or(a.ClientSecret.Confidence, secretConfidence),
			Regex:        secretRegex,
			Keywords:     shortestKeywords(secretKeywords),
			Components:   components,
			FilterExpr:   cmp.Or(a.ClientSecret.FilterExpr, MinEntropy(3.5)),
			ValidateExpr: validate,
			AnalyzeExpr:  a.AnalyzeExpr,
			Tests:        secretTests,
		},
	}
}

// check validates a value's regex and prefix keywords, and returns the
// prefix keywords in lowercase.
func (v OAuthValue) check(fail func(string, string, ...any), name string) []string {
	setting := name + ".Pattern"
	if v.Pattern == "" {
		fail(setting, "is empty")
	}
	if _, err := regexp.Compile(v.Pattern); err != nil {
		fail(setting, "doesn't compile: %v", err)
	}
	re, err := syntax.Parse(v.Pattern, syntax.Perl)
	if err != nil {
		fail(setting, "doesn't compile: %v", err)
	}
	if re.MaxCap() != 0 {
		fail(setting, "has a capture group; write (?:...) instead. Pattern is only the value's shape, such as `[a-z0-9]{32}`: field names and boundaries are built in, so don't use a rulebuilder helper")
	}
	if len(v.PrefixKeywords) == 0 {
		return nil
	}

	setting = name + ".PrefixKeywords"
	var keywords []string
	for i, keyword := range v.PrefixKeywords {
		if len(keyword) < 3 {
			fail(fmt.Sprintf("%s[%d]", setting, i), "%q is shorter than 3 characters", keyword)
		}
		keywords = appendNew(keywords, strings.ToLower(keyword))
	}
	used := map[string]bool{}
	for _, prefix := range literalPrefixes(re) {
		literal := strings.ToLower(prefix.s)
		i := slices.IndexFunc(keywords, func(k string) bool { return strings.HasPrefix(literal, k) })
		switch {
		case i >= 0:
			used[keywords[i]] = true
		case literal == "":
			fail(setting, "are set, but a branch of %s.Pattern has no literal prefix; every branch must start with one of them, so write [IO]v23 as Iv23|Ov23", name)
		default:
			fail(setting, "has none that starts the %s.Pattern branch beginning %q; add %q", name, prefix.s, prefix.s)
		}
	}
	for i, keyword := range keywords {
		if !used[keyword] {
			fail(fmt.Sprintf("%s[%d]", setting, i), "%q doesn't start any branch of %s.Pattern", v.PrefixKeywords[i], name)
		}
	}
	return keywords
}

// aliases checks a value's aliases and returns them in lowercase.
func (v OAuthValue) aliases(fail func(string, string, ...any), role oauthRole, names []string) []string {
	setting := role.String() + ".Aliases"
	if len(v.Aliases) != 0 && len(v.PrefixKeywords) != 0 {
		fail(setting, "has no effect: a value with PrefixKeywords is matched anywhere, so remove it")
	}
	var out []string
	for i, alias := range v.Aliases {
		setting := fmt.Sprintf("%s[%d]", setting, i)
		words := oauthNameWords(alias)
		if !oauthWords.MatchString(alias) || len(words) < 2 {
			fail(setting, "%q must be two or more words of letters and digits separated by spaces, such as \"pdf services client id\"; one word is an extra field (ExtraFields) or a provider name (Keywords)", alias)
		}
		for _, name := range names {
			if nameWords := oauthNameWords(name); len(words) > len(nameWords) && slices.Equal(words[:len(nameWords)], nameWords) {
				fail(setting, "%q starts with the keyword %q, which already covers it; add %q to ExtraFields if it isn't matched", alias, name, strings.Join(words[len(nameWords):], " "))
			}
		}
		joined := strings.Join(words, " ")
		for _, trap := range oauthTrapFields(role) {
			if strings.Contains(" "+joined+" ", " "+trap+" ") {
				fail(setting, "%q contains the trap name %q (section 11.2); it usually names another credential", alias, trap)
			}
		}
		out = appendNew(out, joined)
	}
	return out
}

// fieldSet is every field name the value matches.
func (v OAuthValue) fieldSet(role oauthRole) []string {
	qualified, direct := role.builtInFields()
	return appendNew(appendNew(slices.Clone(qualified), direct...), normalizeFields(v.ExtraFields)...)
}

type literalPrefix struct {
	s        string
	complete bool // the whole branch is this literal
}

// literalPrefixes returns the literal each branch of re starts with. The
// parser factors common prefixes, so Iv1\.|Iv23 is Iv(?:1\.|23); this undoes
// that.
func literalPrefixes(re *syntax.Regexp) []literalPrefix {
	switch re.Op {
	case syntax.OpLiteral:
		return []literalPrefix{{string(re.Rune), true}}
	case syntax.OpAlternate:
		var out []literalPrefix
		for _, sub := range re.Sub {
			out = append(out, literalPrefixes(sub)...)
		}
		return out
	case syntax.OpConcat:
		acc := []literalPrefix{{"", true}}
		for _, sub := range re.Sub {
			var next []literalPrefix
			for _, a := range acc {
				if !a.complete {
					next = append(next, a)
					continue
				}
				for _, b := range literalPrefixes(sub) {
					next = append(next, literalPrefix{a.s + b.s, b.complete})
				}
			}
			acc = next
		}
		return acc
	}
	return []literalPrefix{{"", false}}
}

func fullMatch(pattern, value string) bool {
	re, err := regexp.Compile(`^(?:` + pattern + `)$`)
	return err == nil && re.MatchString(value)
}

// oauthNameKeywords are a role's keywords for names: each name in every
// spelling its separators allow. A two-character name such as "fb" is too
// common alone, but only ever starts a variable name, so its keywords are the
// name joined to each word that can follow it in the role's regex, by each
// separator the regex allows: fbappsecret, fb_app, fb.client, Fb:AppSecret,
// Fb__AppSecret. Aho-Corasick matches them all in one pass.
//
// Don't shorten these to "fb_". The scanner may trim a keyword's trailing
// punctuation to search for "fb", and one search term under three bytes turns
// off the keyword matcher's fast skipping for every rule, which makes scanning
// binary files much slower.
func oauthNameKeywords(names []string, role oauthRole, extraFields []string) []string {
	var keywords []string
	for _, name := range names {
		if len(name) != 2 {
			keywords = appendNew(keywords, oauthSpellings(oauthNameWords(name))...)
			continue
		}
		for _, word := range oauthShortNameFollowers(role, extraFields) {
			for _, sep := range oauthShortNameSeparators {
				keywords = appendNew(keywords, name+sep+word)
			}
		}
	}
	return keywords
}

// oauthShortNameSeparators are the spellings of oauthNameSeparator: none,
// __, space, :, _, . and -.
var oauthShortNameSeparators = []string{"", "__", " ", ":", "_", ".", "-"}

// oauthShortNameFollowers are the words that can come straight after a
// two-character name in a role's regex: a qualifier, an environment, the
// first word of a multi-word field, or a one-word field.
func oauthShortNameFollowers(role oauthRole, extraFields []string) []string {
	qualified, direct := role.builtInFields()
	words := appendNew(slices.Clone(oauthQualifiers), oauthEnvironments...)
	for _, field := range append(slices.Clone(qualified), normalizeFields(extraFields)...) {
		words = appendNew(words, strings.Fields(field)[0])
	}
	return appendNew(words, direct...)
}

// shortestKeywords drops each keyword that contains another: a keyword only
// needs to occur in the text, so "zoho_crm" adds nothing to "zoho".
func shortestKeywords(keywords []string) []string {
	var out []string
	for _, keyword := range keywords {
		if !slices.ContainsFunc(keywords, func(k string) bool { return k != keyword && strings.Contains(keyword, k) }) {
			out = append(out, keyword)
		}
	}
	return out
}

// oauthAliasKeywords are the keywords for aliases, in every spelling.
func oauthAliasKeywords(aliases []string) []string {
	var keywords []string
	for _, alias := range aliases {
		keywords = appendNew(keywords, oauthSpellings(oauthNameWords(alias))...)
	}
	return keywords
}

// oauthSpellings joins words with each separator a name may use.
func oauthSpellings(words []string) []string {
	var out []string
	for _, sep := range []string{"", "_", "-", ".", " "} {
		out = appendNew(out, strings.Join(words, sep))
	}
	return out
}

// oauthTrapFields returns the field names that OAuthTraps uses for a role's
// value, such as "webhook secret", derived from templates like
// {p}_webhook_secret={secret}.
func oauthTrapFields(role oauthRole) []string {
	placeholder := "={secret}"
	if role == oauthIDRole {
		placeholder = "={id}"
	}
	var fields []string
	for _, template := range OAuthTraps {
		name, ok := strings.CutSuffix(template, placeholder)
		if !ok {
			continue
		}
		if name, ok = strings.CutPrefix(name, "{p}_"); ok && !strings.ContainsAny(name, "\n{}()") {
			fields = appendNew(fields, strings.ReplaceAll(name, "_", " "))
		}
	}
	return fields
}
