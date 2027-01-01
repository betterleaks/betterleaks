package exprruntime

import (
	"fmt"

	"github.com/expr-lang/expr/ast"
)

// The result parser remains the authority for the public capability schema.
// Keeping this small ordered vocabulary here avoids coupling the Expr runtime
// to the report package, which is higher in the dependency graph.
var analysisCapabilityOrder = [...]string{
	"read",
	"write",
	"read_secrets",
	"create_credentials",
	"manage_users",
	"admin",
}

// validationUses counts how a program uses validation: every mention, and those
// that only read a named field other than json, such as validation.analysis.
type validationUses struct {
	all, otherFields int
}

func (u *validationUses) Visit(node *ast.Node) {
	switch n := (*node).(type) {
	case *ast.IdentifierNode:
		if n.Value == "validation" || n.Value == "$env" {
			u.all++
		}
	case *ast.MemberNode:
		object, ok := n.Node.(*ast.IdentifierNode)
		if !ok || object.Value != "validation" {
			return
		}
		if field, ok := n.Property.(*ast.StringNode); ok && field.Value != "json" {
			u.otherFields++
		}
	}
}

// readsResponseJSON is true unless every use of validation names another field,
// so an indirect read such as let v = validation; v.json counts.
func readsResponseJSON(node ast.Node) bool {
	var uses validationUses
	ast.Walk(&node, &uses)
	return uses.all > uses.otherFields
}

func analysisNamespace() map[string]any {
	return map[string]any{
		"capabilities": analysisCapabilities,
	}
}

// analysisCapabilities turns capability predicates into the positive-only
// list accepted by the analysis result contract.
func analysisCapabilities(value any) ([]string, error) {
	conditions, ok := analysisConditionMap(value)
	if !ok {
		return nil, fmt.Errorf("analysis.capabilities: expected an object, got %T", value)
	}

	for capability, enabled := range conditions {
		if !knownAnalysisCapability(capability) {
			return nil, fmt.Errorf("analysis.capabilities: unknown capability %q", capability)
		}
		if _, ok := enabled.(bool); !ok {
			return nil, fmt.Errorf("analysis.capabilities: %q must be a boolean", capability)
		}
	}

	result := make([]string, 0, len(conditions))
	for _, capability := range analysisCapabilityOrder {
		if enabled, _ := conditions[capability].(bool); enabled {
			result = append(result, capability)
		}
	}
	return result, nil
}

func knownAnalysisCapability(name string) bool {
	for _, capability := range analysisCapabilityOrder {
		if capability == name {
			return true
		}
	}
	return false
}

func analysisConditionMap(value any) (map[string]any, bool) {
	switch value := value.(type) {
	case map[string]any:
		return value, true
	case map[string]bool:
		result := make(map[string]any, len(value))
		for key, enabled := range value {
			result[key] = enabled
		}
		return result, true
	case map[any]any:
		result := make(map[string]any, len(value))
		for key, enabled := range value {
			name, ok := key.(string)
			if !ok {
				return nil, false
			}
			result[name] = enabled
		}
		return result, true
	default:
		return nil, false
	}
}
