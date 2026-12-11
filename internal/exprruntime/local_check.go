package exprruntime

import (
	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/vm"
)

// LocalCheck uses a closed environment at both compile time and evaluation.
// It has no provider runtime, request helpers, environment or host context.
type LocalCheck struct {
	program  *vm.Program
	analysis bool
}

func localInputs(finding, components, validation map[string]any, analysis bool) bindings {
	b := bindings{"finding": finding, "components": components}
	if analysis {
		b["validation"] = validation
		b["analysis"] = analysisNamespace()
	}
	return b
}

// CompileLocalCheck accepts pure Expr and the analysis.capabilities helper.
func CompileLocalCheck(source string, analysis bool) (*LocalCheck, error) {
	env := compileEnv(localInputs(nil, nil, nil, analysis))
	program, err := expr.Compile(source, expr.Env(env))
	if err != nil {
		return nil, err
	}
	return &LocalCheck{program: program, analysis: analysis}, nil
}

func (p *LocalCheck) Eval(finding, components, validation map[string]any) (any, error) {
	return expr.Run(p.program, localInputs(finding, components, validation, p.analysis))
}
