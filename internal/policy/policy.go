// Package policy compiles and evaluates CEL expressions for row-level security.
//
// An expression sees three maps and a timestamp:
//
//	principal  {id, name, kind, groups, roles, admin}
//	row        {key, owner, owner_name, labels, access, created_at, updated_at, expires_at}
//	request    {ip, project, env, collection, action, labels}
//	now        unix milliseconds
//
// and must return a bool. Compilation is cached by expression text.
package policy

import (
	"errors"
	"fmt"
	"sync"

	"cel.dev/cel-go/cel"
)

// RLS holds one expression per action; an empty expression allows the action.
type RLS struct {
	Read   string `json:"read,omitempty"`
	Create string `json:"create,omitempty"`
	Write  string `json:"write,omitempty"`
	Delete string `json:"delete,omitempty"`
}

// Actions in the order they are shown.
var Actions = []string{"read", "create", "write", "delete"}

func (p *RLS) Empty() bool {
	return p == nil || (p.Read == "" && p.Create == "" && p.Write == "" && p.Delete == "")
}

// Expr returns the expression for an action.
func (p *RLS) Expr(action string) string {
	if p == nil {
		return ""
	}
	switch action {
	case "read":
		return p.Read
	case "create":
		return p.Create
	case "write":
		return p.Write
	case "delete":
		return p.Delete
	}
	return ""
}

// Validate compiles every expression and names the first one that fails.
func (p *RLS) Validate() error {
	for _, a := range Actions {
		if e := p.Expr(a); e != "" {
			if len(e) > 2000 {
				return fmt.Errorf("%s policy: longer than 2000 characters", a)
			}
			if _, err := compile(e); err != nil {
				return fmt.Errorf("%s policy: %w", a, err)
			}
		}
	}
	return nil
}

// Input is what an expression can see.
type Input struct {
	Principal map[string]any
	Row       map[string]any
	Request   map[string]any
	Now       int64
}

// Eval runs the policy for action. An empty expression allows; a compile or
// evaluation error denies, and the error says why.
func (p *RLS) Eval(action string, in Input) (bool, error) {
	expr := p.Expr(action)
	if expr == "" {
		return true, nil
	}
	prg, err := compile(expr)
	if err != nil {
		return false, err
	}
	out, _, err := prg.Eval(map[string]any{
		"principal": in.Principal, "row": in.Row, "request": in.Request, "now": in.Now,
	})
	if err != nil {
		return false, err
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, errors.New("the policy did not return true or false")
	}
	return b, nil
}

var (
	envOnce sync.Once
	env     *cel.Env
	envErr  error
	cache   sync.Map // expression -> cel.Program
)

func celEnv() (*cel.Env, error) {
	envOnce.Do(func() {
		dyn := cel.MapType(cel.StringType, cel.DynType)
		env, envErr = cel.NewEnv(
			cel.Variable("principal", dyn),
			cel.Variable("row", dyn),
			cel.Variable("request", dyn),
			cel.Variable("now", cel.IntType),
		)
	})
	return env, envErr
}

func compile(expr string) (cel.Program, error) {
	if p, ok := cache.Load(expr); ok {
		return p.(cel.Program), nil
	}
	e, err := celEnv()
	if err != nil {
		return nil, err
	}
	ast, iss := e.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, iss.Err()
	}
	if t := ast.OutputType(); t != cel.BoolType && t != cel.DynType {
		return nil, fmt.Errorf("must return true or false, not %s", t)
	}
	// Cost limit: a policy runs per row, so it must stay cheap.
	prg, err := e.Program(ast, cel.CostLimit(10000), cel.InterruptCheckFrequency(100))
	if err != nil {
		return nil, err
	}
	cache.Store(expr, prg)
	return prg, nil
}
