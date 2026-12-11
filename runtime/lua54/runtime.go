// Package lua54 implements bounded, isolated Lua 5.4 script profiles.
// Its NSE profile is an experimental subset, not a replacement for Nmap NSE.
package lua54

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/SiriusScan/scribe"
	"github.com/SiriusScan/scribe/internal/execdiag"
	"github.com/SiriusScan/scribe/internal/thirdparty/golua/lib/base"
	"github.com/SiriusScan/scribe/internal/thirdparty/golua/lib/mathlib"
	"github.com/SiriusScan/scribe/internal/thirdparty/golua/lib/stringlib"
	"github.com/SiriusScan/scribe/internal/thirdparty/golua/lib/tablelib"
	"github.com/SiriusScan/scribe/internal/thirdparty/golua/lib/utf8lib"
	rt "github.com/SiriusScan/scribe/internal/thirdparty/golua/runtime"
)

// Limits accounts for Lua VM work; Memory is allocation accounting, not RSS.
// Zero values select finite defaults. Trusted Go capabilities must separately
// honor context cancellation and bound their own resources.
type Limits = scribe.Limits

// Options configures finite VM limits, trusted capabilities and bounded immutable code caches.
type Options struct {
	// Limits sets runtime ceilings; zero uses 10 million CPU units, 32 MiB and five seconds.
	Limits Limits
	// Functions registers exact trusted capability names; nil registers none. Names and functions must be nonempty.
	Functions map[string]scribe.Function
	// CacheEntries counts cached templates; zero selects 128, -1 disables, values outside -1–4096 are invalid.
	CacheEntries int
	// CacheBytes bounds retained template accounting bytes; zero selects 16 MiB.
	CacheBytes uint64
}

type runtime struct {
	dialect   scribe.Dialect
	limits    Limits
	functions map[string]scribe.Function
	cache     programCache
}

// NewNative creates the version 1 Sirius script profile.
func NewNative(options Options) (scribe.Runtime, error) { return newRuntime(scribe.Sirius, options) }

// NewNSE creates an experimental NSE-shaped profile with helper modules only.
// Native Go capabilities are deliberately unavailable to this profile.
func NewNSE(options Options) (scribe.Runtime, error) { return newRuntime(scribe.NSE, options) }

func newRuntime(dialect scribe.Dialect, options Options) (*runtime, error) {
	limits := options.Limits
	if limits.Timeout < 0 {
		return nil, errors.New("Lua timeout must be positive")
	}
	if limits.CPU == 0 {
		limits.CPU = 10_000_000
	}
	if limits.Memory == 0 {
		limits.Memory = 32 << 20
	}
	if limits.Timeout == 0 {
		limits.Timeout = 5 * time.Second
	}
	functions := make(map[string]scribe.Function, len(options.Functions))
	for name, function := range options.Functions {
		if name == "" || function == nil {
			return nil, errors.New("capability names and functions must be nonempty")
		}
		functions[name] = function
	}
	if options.CacheEntries < -1 || options.CacheEntries > 4096 {
		return nil, errors.New("cache entries must be -1 through 4096")
	}
	if options.CacheEntries == 0 {
		options.CacheEntries = 128
	}
	if options.CacheBytes == 0 {
		options.CacheBytes = 16 << 20
	}
	return &runtime{dialect: dialect, limits: limits, functions: functions, cache: programCache{entries: options.CacheEntries, ceiling: options.CacheBytes}}, nil
}

// Dialect reports the explicitly configured script profile.
func (r *runtime) Dialect() scribe.Dialect { return r.dialect }

// Execute owns a fresh VM. Cancellation of CPU-only code is bounded by VM
// quotas; no goroutine attempts to mutate or interrupt a running interpreter.
func (r *runtime) Execute(ctx context.Context, task scribe.Task) (output scribe.Output, err error) {
	if ctx == nil {
		return output, errors.New("context is required")
	}
	if task.Script.Dialect != r.dialect {
		return output, errors.New("script dialect does not match runtime")
	}
	if len(task.Script.Source) == 0 || len(task.Script.Source) > scribe.MaxSourceBytes {
		return output, errors.New("Lua source must contain 1 to 1048576 bytes")
	}
	if err := task.Target.Validate(); err != nil {
		return output, err
	}
	if err := ctx.Err(); err != nil {
		return output, err
	}
	limits := r.limits
	if task.Limits.Timeout < 0 {
		return output, errors.New("negative job timeout")
	}
	if task.Limits.CPU > 0 {
		limits.CPU = min(limits.CPU, task.Limits.CPU)
	}
	if task.Limits.Memory > 0 {
		limits.Memory = min(limits.Memory, task.Limits.Memory)
	}
	if task.Limits.Timeout > 0 {
		limits.Timeout = min(limits.Timeout, task.Limits.Timeout)
	}
	ctx, cancel := context.WithTimeout(ctx, limits.Timeout)
	defer cancel()
	plan, key, planErr := r.plan(task.Script)
	if planErr != nil {
		return output, planErr
	}
	if err := ctx.Err(); err != nil {
		return output, err
	}
	if !plan.Matches(task.Target) {
		if r.dialect == scribe.NSE {
			execdiag.Record(ctx, execdiag.Observation{Code: execdiag.ExcludedByHints, Phase: execdiag.Plan})
		}
		return scribe.Output{Skipped: true, SkipReason: "script hints exclude supplied endpoint facts"}, nil
	}
	var denied *scribe.CapabilityDeniedError
	defer func() {
		if denied != nil {
			err = denied
			output = scribe.Output{}
		}
	}()

	logs := &logBuffer{}
	defer func() { output.Logs = string(logs.data); output.LogsTruncated = logs.truncated }()
	vm := rt.New(logs)
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("Lua runtime panic: %v", recovered)
			output = scribe.Output{}
		}
	}()
	defer vm.Close(nil)
	duration := limits.Timeout
	if deadline, ok := ctx.Deadline(); ok {
		duration = min(duration, time.Until(deadline))
	}
	if duration <= 0 {
		return output, context.DeadlineExceeded
	}
	millis := uint64(duration / time.Millisecond)
	if duration%time.Millisecond != 0 {
		millis++
	}
	_, err = vm.MainThread().CallContext(rt.RuntimeContextDef{HardLimits: rt.RuntimeResources{Cpu: limits.CPU, Memory: limits.Memory, Millis: millis}}, func() error {
		modules := loadLibraries(vm)
		setFunction(vm, vm.GlobalEnv(), "print", func(t *rt.Thread, c *rt.GoCont) (rt.Cont, error) { return c.Next(), base.Print(t, c.Etc()) }, 0, true)
		vm.SetEnv(vm.GlobalEnv(), "log", vm.GlobalEnv().Get(rt.StringValue("print")))
		if r.dialect == scribe.Sirius {
			module := rt.NewTable()
			setFunction(vm, module, "call", r.capability(ctx, task, &denied), 1, true)
			modules["sirius"] = rt.TableValue(module)
			vm.SetEnv(vm.GlobalEnv(), "sirius", modules["sirius"])
			modules["release"] = loadReleaseLibrary(vm)
			vm.SetEnv(vm.GlobalEnv(), "release", modules["release"])
		} else if err := loadNSE(ctx, vm, task, modules); err != nil {
			return execdiag.At(err, execdiag.Initialize)
		}
		setFunction(vm, vm.GlobalEnv(), "require", func(t *rt.Thread, c *rt.GoCont) (rt.Cont, error) {
			name, err := c.StringArg(0)
			if err != nil {
				return nil, err
			}
			module, ok := modules[name]
			if !ok {
				err := fmt.Errorf("unsupported Lua module %q in %s profile", name, r.dialect)
				if r.dialect == scribe.NSE {
					return nil, rt.NewErrorWithCause(rt.StringValue(err.Error()), execdiag.WithCode(err, execdiag.UnsupportedModule))
				}
				return nil, err
			}
			return c.PushingNext1(t.Runtime, module), nil
		}, 1, false)
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk, err := r.load(vm, task.Script, key)
		if err != nil {
			return execdiag.At(fmt.Errorf("load script: %w", err), execdiag.Load)
		}
		value, err := rt.Call1(vm.MainThread(), rt.FunctionValue(chunk))
		if err != nil {
			return execdiag.At(fmt.Errorf("initialize script: %w", err), execdiag.Initialize)
		}
		if r.dialect == scribe.Sirius {
			output, err = runNative(ctx, vm, task, value)
		} else {
			output, err = runNSE(ctx, vm, task)
		}
		return err
	})
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		return scribe.Output{}, err
	}
	return output, nil
}

// Native dispatch can perform authorized I/O, so it does not claim IoSafe.
const compliance = rt.ComplyCpuSafe | rt.ComplyMemSafe | rt.ComplyTimeSafe

func setFunction(vm *rt.Runtime, table *rt.Table, name string, fn rt.GoFunctionFunc, count int, variadic bool) {
	vm.SetEnvGoFunc(table, name, fn, count, variadic).SolemnlyDeclareCompliance(compliance)
}

var baseOnce sync.Once
var baseValues map[rt.Value]rt.Value
var tableValues map[rt.Value]rt.Value
var utf8Values map[rt.Value]rt.Value
var mathValues, stringValues, stringMetaValues map[rt.Value]rt.Value

func libraryValues(table *rt.Table) map[rt.Value]rt.Value {
	values := make(map[rt.Value]rt.Value)
	for k, v, ok := table.Next(rt.NilValue); ok && !k.IsNil(); k, v, ok = table.Next(k) {
		values[k] = v
	}
	return values
}

// Keys and builtin values are immutable snapshots; SetTable is the same
// accounted insertion used by SetEnv, without boxing each string key again.
func populateLibrary(vm *rt.Runtime, values map[rt.Value]rt.Value) *rt.Table {
	table := rt.NewTableWithHashCapacity(len(values) + 1)
	for name, value := range values {
		vm.SetTable(table, name, value)
	}
	return table
}

func loadLibraries(vm *rt.Runtime) map[string]rt.Value {
	// Upstream base.Load mutates package-level GoFunction compliance flags.
	// Initialize those once before publishing immutable builtin values to jobs.
	baseOnce.Do(func() {
		prototype := rt.New(io.Discard)
		defer prototype.Close(nil)
		base.Load(prototype)
		tableModule, _ := tablelib.LibLoader.Load(prototype)
		tableValues = libraryValues(tableModule.AsTable())
		utf8Module, _ := utf8lib.LibLoader.Load(prototype)
		utf8Values = libraryValues(utf8Module.AsTable())
		mathModule, _ := mathlib.LibLoader.Load(prototype)
		mathValues = libraryValues(mathModule.AsTable())
		// These APIs mutate process-global PRNG state.
		delete(mathValues, rt.StringValue("random"))
		delete(mathValues, rt.StringValue("randomseed"))
		stringModule, _ := stringlib.LibLoader.Load(prototype)
		stringValues = libraryValues(stringModule.AsTable())
		delete(stringValues, rt.StringValue("dump"))
		stringMetaValues = libraryValues(prototype.RawMetatable(rt.StringValue("")))
		delete(stringMetaValues, rt.StringValue("__index"))
		baseValues = make(map[rt.Value]rt.Value)
		for _, name := range []string{"assert", "error", "ipairs", "next", "pairs", "pcall", "rawequal", "rawget", "rawlen", "rawset", "select", "tonumber", "tostring", "type", "xpcall", "_VERSION"} {
			baseValues[rt.StringValue(name)] = prototype.GlobalEnv().Get(rt.StringValue(name))
		}
	})
	for name, value := range baseValues {
		vm.SetTable(vm.GlobalEnv(), name, value)
	}
	vm.SetEnv(vm.GlobalEnv(), "_G", rt.TableValue(vm.GlobalEnv()))
	// Builtins are immutable Go functions with no invocation captures.
	// Publish only values; every invocation still owns its mutable library table.
	table := populateLibrary(vm, tableValues)
	modules := map[string]rt.Value{"table": rt.TableValue(table)}
	vm.SetEnv(vm.GlobalEnv(), "table", modules["table"])
	utf8Table := populateLibrary(vm, utf8Values)
	modules["utf8"] = rt.TableValue(utf8Table)
	vm.SetEnv(vm.GlobalEnv(), "utf8", modules["utf8"])
	for name, values := range map[string]map[rt.Value]rt.Value{"string": stringValues, "math": mathValues} {
		value := rt.TableValue(populateLibrary(vm, values))
		modules[name] = value
		vm.SetEnv(vm.GlobalEnv(), name, value)
	}
	meta := populateLibrary(vm, stringMetaValues)
	vm.SetEnv(meta, "__index", modules["string"])
	vm.SetStringMeta(meta)
	return modules
}

func (r *runtime) capability(ctx context.Context, task scribe.Task, denied **scribe.CapabilityDeniedError) rt.GoFunctionFunc {
	return func(t *rt.Thread, c *rt.GoCont) (rt.Cont, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name, err := c.StringArg(0)
		if err != nil {
			return nil, err
		}
		if task.Capabilities != nil {
			granted := false
			for _, grant := range task.Capabilities {
				if grant == name {
					granted = true
				}
			}
			if !granted {
				*denied = &scribe.CapabilityDeniedError{Capability: name}
				return nil, *denied
			}
		}
		function, ok := r.functions[name]
		if !ok {
			return nil, fmt.Errorf("unregistered Sirius capability %q", name)
		}
		converter := newConversion(ctx, t.Runtime)
		if len(c.Etc()) > MaxValueNodes {
			return nil, errors.New("capability argument count exceeds 10000")
		}
		arguments := make([]any, len(c.Etc()))
		for i, value := range c.Etc() {
			arguments[i], err = converter.fromLua(value, 0)
			if err != nil {
				return nil, fmt.Errorf("capability arguments: %w", err)
			}
		}
		value, err := function(ctx, task.Target, arguments)
		if err != nil {
			return nil, fmt.Errorf("capability %q: %w", name, err)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		result, err := newConversion(ctx, t.Runtime).toLua(value, 0)
		if err != nil {
			return nil, fmt.Errorf("capability %q result: %w", name, err)
		}
		return c.PushingNext1(t.Runtime, result), nil
	}
}

func runNative(ctx context.Context, vm *rt.Runtime, task scribe.Task, value rt.Value) (scribe.Output, error) {
	script, ok := value.TryTable()
	if !ok {
		return scribe.Output{}, errors.New("Sirius script must return a table")
	}
	version := script.Get(rt.StringValue("api_version"))
	if number, ok := version.TryInt(); !ok || number != 1 {
		return scribe.Output{}, errors.New("Sirius script api_version must be 1")
	}
	converter := newConversion(ctx, vm)
	target, err := converter.toLua(map[string]any{
		"host": task.Target.Host, "ip": task.Target.IP, "port": int(task.Target.Port),
		"protocol": task.Target.Protocol, "state": task.Target.State, "tls": task.Target.TLS,
		"service": task.Target.Service, "product": task.Target.Product, "version": task.Target.Version,
		"confidence": task.Target.Confidence,
	}, 0)
	if err != nil {
		return scribe.Output{}, err
	}
	args, err := converter.toLua(task.Script.Args, 0)
	if err != nil {
		return scribe.Output{}, fmt.Errorf("script args: %w", err)
	}
	if args.IsNil() {
		args = rt.TableValue(rt.NewTable())
	}
	if rule := script.Get(rt.StringValue("rule")); !rule.IsNil() {
		matches, err := evaluateRule(ctx, vm, rule, target, args)
		if err != nil {
			return scribe.Output{}, err
		}
		if !matches {
			return scribe.Output{Skipped: true, SkipReason: "script rule did not match"}, nil
		}
	}
	action := script.Get(rt.StringValue("action"))
	if _, ok := action.TryCallable(); !ok {
		return scribe.Output{}, errors.New("script action must be a function")
	}
	if err := ctx.Err(); err != nil {
		return scribe.Output{}, err
	}
	result, err := rt.Call1(vm.MainThread(), action, target, args)
	if err != nil {
		return scribe.Output{}, fmt.Errorf("script action: %w", err)
	}
	return nativeOutput(ctx, vm, result)
}

func evaluateRule(ctx context.Context, vm *rt.Runtime, rule rt.Value, args ...rt.Value) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if _, ok := rule.TryCallable(); !ok {
		return false, errors.New("script rule must be a function")
	}
	value, err := rt.Call1(vm.MainThread(), rule, args...)
	if err != nil {
		return false, fmt.Errorf("script rule: %w", err)
	}
	result, ok := value.TryBool()
	if !ok {
		return false, errors.New("script rule must return a boolean")
	}
	return result, nil
}

// logBuffer bounds retained diagnostics independently of VM and output limits.
type logBuffer struct {
	data      []byte
	truncated bool
}

// Write appends bounded log data and records truncation.
func (b *logBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := (64 << 10) - len(b.data)
	if len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	b.data = append(b.data, p...)
	return n, nil
}
