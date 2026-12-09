package rulebuilder

import (
	"fmt"
	"strconv"
	"strings"
)

// Expressions shared by provider filters, validators, and analyzers.

func MinEntropy(threshold float64) string {
	return fmt.Sprintf(`entropy(finding["secret"]) < %.1f`, threshold)
}

// InScopeFilter prepends a !inScope(finding, owners, fields) guard to
// baseFilter so secondary-anchor and structured value-record matches are only
// retained when directly provider-named or inside a structured scope owned by
// one of owners (with fields disambiguating generic value/<string> wrappers).
func InScopeFilter(owners, fields []string, baseFilter string) string {
	var sb strings.Builder
	sb.WriteString(`!inScope(finding, [`)
	for i, o := range owners {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(strconv.Quote(o))
	}
	sb.WriteString(`]`)
	if len(fields) > 0 {
		sb.WriteString(`, [`)
		for i, f := range fields {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(strconv.Quote(f))
		}
		sb.WriteByte(']')
	}
	sb.WriteByte(')')
	baseFilter = strings.TrimSpace(baseFilter)
	if baseFilter == "" {
		return sb.String()
	}
	sb.WriteString(" || ")
	if strings.ContainsAny(baseFilter, "?\n") {
		sb.WriteByte('(')
		sb.WriteString(baseFilter)
		sb.WriteByte(')')
	} else {
		sb.WriteString(baseFilter)
	}
	return sb.String()
}

const MinEntropyAndTokenEfficiency = `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`

func BearerGetValidationExpr(url string, successCheck string) string {
	return `let r = http.get("` + url + `", {
    "Authorization": "Bearer " + finding["secret"],
    "Accept": "application/json"
  });
r.status == 200 && (` + successCheck + `) ? {
    "result": "valid"
  } : r.status in [401, 403] ? {
    "result": "invalid",
    "reason": "Unauthorized"
  } : validate.unknown(r)
`
}

// IdentityOnlyAnalyzeExpr analyzes self-profile responses, which identify an
// owner without proving effective resource permissions. Each validator
// allowlists identity and metadata fields before placing them in the private
// handoff; no response payload is copied wholesale.
const IdentityOnlyAnalyzeExpr = `let input = validation.analysis;
{
  "identity": input["identity"] ?? {},
  "metadata": input["metadata"] ?? {},
  "capabilities": []
}`
