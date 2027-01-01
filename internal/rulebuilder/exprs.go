package rulebuilder

import "fmt"

// Expressions shared by provider filters, validators, and analyzers.

func MinEntropy(threshold float64) string {
	return fmt.Sprintf(`entropy(finding["secret"]) < %.1f`, threshold)
}

const MinEntropyAndTokenEfficiency = `entropy(finding["secret"]) < 3.0 || tokenRatio(finding["secret"]) >= 2.5`

// IdentityOnlyAnalyzeExpr analyzes self-profile responses, which identify an
// owner without proving effective resource permissions. It reports the identity
// and metadata that a custom ValidateExpr placed in validation.analysis, so the
// validator must pass only fields that are safe to report. With HTTPCheck, read
// the fields from validation.json in an AnalyzeExpr instead.
const IdentityOnlyAnalyzeExpr = `let input = validation.analysis;
{
  "identity": input["identity"] ?? {},
  "metadata": input["metadata"] ?? {},
  "capabilities": []
}`
