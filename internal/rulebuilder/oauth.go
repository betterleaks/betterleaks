package rulebuilder

import (
	"regexp"
	"slices"
	"strings"
)

type oauthRole int

const (
	oauthIDRole oauthRole = iota
	oauthSecretRole
)

func (r oauthRole) String() string {
	if r == oauthIDRole {
		return "ClientID"
	}
	return "ClientSecret"
}

// builtInFields returns the role's shared multi-word fields and its fields
// that only follow a provider name directly.
func (r oauthRole) builtInFields() (qualified, direct []string) {
	if r == oauthIDRole {
		return oauthIDFields, oauthIDDirectFields
	}
	return oauthSecretFields, oauthSecretDirectFields
}

// oauthValueRegex builds a role's regex: a value in a field named for one of
// names, either a direct name such as GITHUB_CLIENT_ID or a field inside a
// scope the provider owns, such as new GitHubStrategy({ clientID: ... }).
// Names of two characters, such as "gh", only prefix direct names. fields
// adds provider-specific field names and aliases are whole direct names. bare
// also matches the role's multi-word fields with no provider name, for an ID
// next to a prefixed secret. A secret never matches without a name.
func oauthValueRegex(role oauthRole, names []string, pattern string, fields, aliases []string, bare bool) string {
	var owners, short []string
	for _, name := range names {
		if len(name) == 2 {
			short = append(short, oauthNamePattern(name))
		} else {
			owners = append(owners, oauthNamePattern(name))
		}
	}
	if len(owners) == 0 {
		panic("rulebuilder: OAuth names need at least one name of 3 or more characters")
	}

	// Multi-word fields may follow qualifiers. A single-word field from fields
	// counts in direct names and in scopes; the built-in bare id and secret
	// only in direct names.
	qualified, direct := role.builtInFields()
	qualified, direct = slices.Clone(qualified), slices.Clone(direct)
	var single []string
	for _, field := range normalizeFields(fields) {
		if strings.Contains(field, " ") {
			qualified = appendNew(qualified, field)
		} else {
			single = appendNew(single, field)
		}
	}
	direct = appendNew(direct, single...)
	scope := appendNew(slices.Clone(qualified), single...)

	opts := providerAssignmentOptions{
		fields: assignmentNamePatterns(scope),
		oauth: &oauthScope{
			directNames:     short,
			qualifiers:      assignmentNamePatterns(oauthQualifiers),
			environments:    assignmentNamePatterns(oauthEnvironments),
			qualifiedFields: assignmentNamePatterns(qualified),
			directFields:    assignmentNamePatterns(direct),
			scopeFields:     assignmentNamePatterns(single),
			bare:            bare,
		},
	}
	for _, alias := range aliases {
		opts.aliases = append(opts.aliases, oauthNamePattern(alias))
	}
	pattern, insensitive := strings.CutPrefix(pattern, "(?i)")
	return providerAssignmentRegex(owners, opts, pattern, insensitive)
}

// oauthNamePattern matches a provider name with any separator between its
// words, so "linked_in" also matches linkedin, linked-in and linked.in.
func oauthNamePattern(name string) string {
	words := oauthNameWords(name)
	for i, word := range words {
		words[i] = regexp.QuoteMeta(word)
	}
	return strings.Join(words, `[ _.-]?`)
}

func oauthNameWords(name string) []string {
	return strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return r == ' ' || r == '_' || r == '.' || r == '-'
	})
}

// normalizeFields writes each field as lowercase words separated by single
// spaces, the form the vocabulary uses.
func normalizeFields(fields []string) []string {
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		out = appendNew(out, strings.Join(strings.Fields(strings.ToLower(field)), " "))
	}
	return out
}

func appendNew(list []string, values ...string) []string {
	for _, value := range values {
		if !slices.Contains(list, value) {
			list = append(list, value)
		}
	}
	return list
}
