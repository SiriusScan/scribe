// SPDX-License-Identifier: Apache-2.0

package runtime

// BindCode binds an immutable compiled code template to a fresh environment.
// The caller accounts for retained code memory before binding. Code and its
// constants must never contain closures, tables or mutable invocation values.
func (r *Runtime) BindCode(c *Code, env Value) *Closure {
	closure := NewClosure(r, c)
	if c.UpvalueCount > 0 {
		closure.AddUpvalue(newCell(env))
	}
	return closure
}

// LibState returns Go-side state a library stored on this runtime under key,
// or nil. The state is owned by this runtime alone: it is never shared with
// another runtime and becomes unreachable with it.
func (r *Runtime) LibState(key any) any {
	return r.libState[key]
}

// SetLibState stores Go-side library state for this runtime under key. The
// caller bounds the state and accounts for any memory it retains.
func (r *Runtime) SetLibState(key, state any) {
	if r.libState == nil {
		r.libState = make(map[any]any, 1)
	}
	r.libState[key] = state
}
