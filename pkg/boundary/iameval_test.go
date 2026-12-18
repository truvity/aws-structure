package boundary_test

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// A small evaluator of one boundary document against one request, for the
// operators the edge deployer boundaries use. It follows IAM's rules for what
// the tests ask of it: a Deny wins; an Allow needs every operator and every key
// of its condition to hold; a missing key fails a positive operator and
// satisfies a negated one; ForAllValues is true of a missing key and
// ForAnyValue false; a policy variable that does not resolve fails the
// condition (and a resource pattern). It is not a general IAM engine.

// request is one call: its action, the resource it names, and the context.
type request struct {
	action   string
	resource string
	// ctx maps a condition key to its values. A single-valued key has one.
	ctx map[string][]string
}

func (r request) with(k string, v ...string) request {
	ctx := map[string][]string{}
	for key, vals := range r.ctx {
		ctx[key] = vals
	}

	ctx[k] = v
	r.ctx = ctx

	return r
}

func (r request) without(k string) request {
	ctx := map[string][]string{}

	for key, vals := range r.ctx {
		if key != k {
			ctx[key] = vals
		}
	}

	r.ctx = ctx

	return r
}

// glob matches s against an IAM pattern: * is any run, ? is one character.
func glob(pattern, s string, fold bool) bool {
	if fold {
		pattern, s = strings.ToLower(pattern), strings.ToLower(s)
	}

	var rec func(p, s string) bool

	rec = func(p, s string) bool {
		for len(p) > 0 {
			switch p[0] {
			case '*':
				for i := 0; i <= len(s); i++ {
					if rec(p[1:], s[i:]) {
						return true
					}
				}

				return false
			case '?':
				if len(s) == 0 {
					return false
				}
			default:
				if len(s) == 0 || s[0] != p[0] {
					return false
				}
			}

			p, s = p[1:], s[1:]
		}

		return len(s) == 0
	}

	return rec(pattern, s)
}

// resolve substitutes ${key} in v from the context. ok is false when a variable
// has no value.
func resolve(v string, ctx map[string][]string) (string, bool) {
	for {
		i := strings.Index(v, "${")
		if i < 0 {
			return v, true
		}

		j := strings.Index(v[i:], "}")
		if j < 0 {
			return v, false
		}

		vals := ctx[v[i+2:i+j]]
		if len(vals) != 1 {
			return v, false
		}

		v = v[:i] + vals[0] + v[i+j+1:]
	}
}

// conditionHolds evaluates one operator over one key.
func conditionHolds(op, key string, want []string, ctx map[string][]string) bool {
	set, quant := "", ""

	if before, after, ok := strings.Cut(op, ":"); ok {
		set, op = before, after
	}

	ifExists := strings.HasSuffix(op, "IfExists")
	op = strings.TrimSuffix(op, "IfExists")

	if op == "Null" {
		_, present := ctx[key]

		return (want[0] == "true") == !present
	}

	var vals []string

	for _, w := range want {
		r, ok := resolve(w, ctx)
		if !ok {
			return false
		}

		vals = append(vals, r)
	}

	negated := strings.Contains(op, "Not")
	base := strings.Replace(op, "Not", "", 1)

	one := func(got string) bool {
		match := func(w string) bool {
			switch base {
			case "StringEquals", "Bool":
				return got == w
			case "StringEqualsIgnoreCase":
				return strings.EqualFold(got, w)
			case "StringLike":
				return glob(w, got, false)
			case "ArnLike":
				return glob(w, got, false)
			case "NumericGreaterThanEquals":
				a, _ := strconv.Atoi(got)
				b, _ := strconv.Atoi(w)

				return a >= b
			}

			panic("operator " + op)
		}

		anyMatch := false

		for _, w := range vals {
			if match(w) {
				anyMatch = true
			}
		}

		return anyMatch != negated
	}

	got, present := ctx[key]
	if !present && ifExists {
		return true
	}

	switch set {
	case "ForAllValues":
		quant = "all"
	case "ForAnyValue":
		quant = "any"
	}

	if quant == "" {
		if !present {
			return negated
		}

		return one(got[0])
	}

	if quant == "all" {
		for _, g := range got {
			if !one(g) {
				return false
			}
		}

		return true
	}

	for _, g := range got {
		if one(g) {
			return true
		}
	}

	return false
}

type evalStatement struct {
	Sid         string
	Effect      string
	Action      any
	NotAction   any
	Resource    any
	NotResource any
	Condition   map[string]map[string]any
}

func (s evalStatement) matches(t *testing.T, r request) bool {
	t.Helper()

	hit := false

	for _, a := range asList(s.Action) {
		if glob(a, r.action, true) {
			hit = true
		}
	}

	// NotAction matches every action the list does not name.
	if s.NotAction != nil {
		hit = true

		for _, a := range asList(s.NotAction) {
			if glob(a, r.action, true) {
				hit = false
			}
		}
	}

	if !hit {
		return false
	}

	hit = false

	for _, p := range asList(s.Resource) {
		if q, ok := resolve(p, r.ctx); ok && glob(q, r.resource, false) {
			hit = true
		}
	}

	// NotResource matches every resource the list does not name.
	if s.NotResource != nil {
		hit = true

		for _, p := range asList(s.NotResource) {
			if q, ok := resolve(p, r.ctx); ok && glob(q, r.resource, false) {
				hit = false
			}
		}
	}

	if !hit {
		return false
	}

	for op, keys := range s.Condition {
		for key, v := range keys {
			if !conditionHolds(op, key, asList(v), r.ctx) {
				return false
			}
		}
	}

	return true
}

// evaluates reports whether the boundary, by itself, allows the request, and
// the Sid of the statement that decided it.
func evaluate(t *testing.T, document string, r request) (bool, string) {
	t.Helper()

	var d struct{ Statement []evalStatement }
	if err := json.Unmarshal([]byte(document), &d); err != nil {
		t.Fatal(err)
	}

	allowed := ""

	for _, s := range d.Statement {
		if !s.matches(t, r) {
			continue
		}

		if s.Effect == "Deny" {
			return false, s.Sid
		}

		allowed = s.Sid
	}

	return allowed != "", allowed
}
