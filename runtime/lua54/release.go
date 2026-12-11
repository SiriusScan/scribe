package lua54

import (
	"context"
	"errors"
	"fmt"
	"sync"

	rt "github.com/SiriusScan/scribe/internal/thirdparty/golua/runtime"
	"github.com/SiriusScan/scribe/release"
)

var (
	releaseOnce   sync.Once
	releaseValues map[rt.Value]rt.Value
)

func initReleaseValues() {
	releaseOnce.Do(func() {
		releaseValues = map[rt.Value]rt.Value{
			rt.StringValue("parse"):       newPureFunc("release.parse", luaReleaseParse, 2, false),
			rt.StringValue("compare"):     newPureFunc("release.compare", luaReleaseCompare, 3, false),
			rt.StringValue("match_rules"): newPureFunc("release.match_rules", luaReleaseMatchRules, 3, false),
		}
	})
}

func newPureFunc(name string, fn rt.GoFunctionFunc, nArgs int, hasEtc bool) rt.Value {
	f := rt.NewGoFunction(fn, name, nArgs, hasEtc)
	f.SolemnlyDeclareCompliance(rt.ComplyCpuSafe | rt.ComplyMemSafe | rt.ComplyTimeSafe | rt.ComplyIoSafe)
	return rt.FunctionValue(f)
}

func loadReleaseLibrary(vm *rt.Runtime) rt.Value {
	initReleaseValues()
	return rt.TableValue(populateLibrary(vm, releaseValues))
}

func optionalScheme(c *rt.GoCont, index int) (release.Scheme, error) {
	if c.NArgs() <= index || c.Arg(index).IsNil() {
		return release.SchemeNumeric, nil
	}
	s, err := c.StringArg(index)
	if err != nil {
		return "", err
	}
	return release.Scheme(s), nil
}

func pushNilErr(t *rt.Thread, c *rt.GoCont, err error) (rt.Cont, error) {
	return c.PushingNext(t.Runtime, rt.NilValue, rt.StringValue(err.Error())), nil
}

func luaReleaseParse(t *rt.Thread, c *rt.GoCont) (rt.Cont, error) {
	raw, err := c.StringArg(0)
	if err != nil {
		return nil, err
	}
	scheme, err := optionalScheme(c, 1)
	if err != nil {
		return nil, err
	}
	t.Runtime.RequireCPU(uint64(16 + len(raw)))
	parsed, err := release.Parse(raw, scheme)
	if err != nil {
		return pushNilErr(t, c, err)
	}
	val, err := newConversion(context.Background(), t.Runtime).toLua(releaseToMap(parsed), 0)
	if err != nil {
		return nil, err
	}
	return c.PushingNext1(t.Runtime, val), nil
}

func luaReleaseCompare(t *rt.Thread, c *rt.GoCont) (rt.Cont, error) {
	a, err := c.StringArg(0)
	if err != nil {
		return nil, err
	}
	b, err := c.StringArg(1)
	if err != nil {
		return nil, err
	}
	scheme, err := optionalScheme(c, 2)
	if err != nil {
		return nil, err
	}
	t.Runtime.RequireCPU(uint64(24 + len(a) + len(b)))
	cmp, err := release.CompareStrings(a, b, scheme)
	if err != nil {
		return pushNilErr(t, c, err)
	}
	return c.PushingNext1(t.Runtime, rt.IntValue(int64(cmp))), nil
}

func luaReleaseMatchRules(t *rt.Thread, c *rt.GoCont) (rt.Cont, error) {
	raw, err := c.StringArg(0)
	if err != nil {
		return nil, err
	}
	if _, err := c.TableArg(1); err != nil {
		return nil, err
	}
	conv := newConversion(context.Background(), t.Runtime)
	rulesVal, err := conv.fromLua(c.Arg(1), 0)
	if err != nil {
		return nil, fmt.Errorf("release.match_rules rules: %w", err)
	}
	rules, err := decodeRules(rulesVal)
	if err != nil {
		return nil, fmt.Errorf("release.match_rules rules: %w", err)
	}
	opts := release.MatchOptions{Scheme: release.SchemeNumeric}
	if c.NArgs() > 2 && !c.Arg(2).IsNil() {
		if _, err := c.TableArg(2); err != nil {
			return nil, err
		}
		optsVal, err := conv.fromLua(c.Arg(2), 0)
		if err != nil {
			return nil, fmt.Errorf("release.match_rules options: %w", err)
		}
		opts, err = decodeMatchOptions(optsVal)
		if err != nil {
			return nil, fmt.Errorf("release.match_rules options: %w", err)
		}
	}
	t.Runtime.RequireCPU(uint64(32 + len(raw) + len(rules)*16))
	batch, err := release.MatchRules(raw, rules, opts)
	if err != nil {
		return pushNilErr(t, c, err)
	}
	out, err := newConversion(context.Background(), t.Runtime).toLua(batchToMap(batch), 0)
	if err != nil {
		return nil, err
	}
	return c.PushingNext1(t.Runtime, out), nil
}

func decodeRules(raw any) ([]release.Rule, error) {
	items, ok := arrayValue(raw)
	if !ok {
		return nil, errors.New("must be an array of rule tables")
	}
	if len(items) > release.MaxRules {
		return nil, fmt.Errorf("exceeds maximum %d rules", release.MaxRules)
	}
	rules := make([]release.Rule, len(items))
	for i, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("rule %d must be a table", i+1)
		}
		var r release.Rule
		for k, v := range obj {
			switch k {
			case "id":
				s, ok := v.(string)
				if !ok {
					return nil, fmt.Errorf("rule %d: id must be a string", i+1)
				}
				r.ID = s
			case "branch":
				s, ok := v.(string)
				if !ok {
					return nil, fmt.Errorf("rule %d: branch must be a string", i+1)
				}
				r.Branch = s
			case "require_platform":
				s, ok := v.(string)
				if !ok {
					return nil, fmt.Errorf("rule %d: require_platform must be a string", i+1)
				}
				r.RequirePlatform = s
			case "has_unverified_prerequisites":
				b, ok := v.(bool)
				if !ok {
					return nil, fmt.Errorf("rule %d: has_unverified_prerequisites must be a boolean", i+1)
				}
				r.HasUnverifiedPrereqs = b
			case "end_of_support_date":
				s, ok := v.(string)
				if !ok {
					return nil, fmt.Errorf("rule %d: end_of_support_date must be a string", i+1)
				}
				r.EndOfSupportDate = s
			case "ranges":
				ranges, err := decodeRanges(v)
				if err != nil {
					return nil, fmt.Errorf("rule %d ranges: %w", i+1, err)
				}
				r.Ranges = ranges
			case "exclude":
				exItems, ok := arrayValue(v)
				if !ok || len(exItems) > release.MaxExcludesPerRule {
					return nil, fmt.Errorf("rule %d: exclude must be an array of at most %d strings", i+1, release.MaxExcludesPerRule)
				}
				r.Exclude = make([]string, len(exItems))
				for j, ex := range exItems {
					s, ok := ex.(string)
					if !ok {
						return nil, fmt.Errorf("rule %d: exclude entries must be strings", i+1)
					}
					r.Exclude[j] = s
				}
			default:
				return nil, fmt.Errorf("rule %d: unknown field %q", i+1, k)
			}
		}
		rules[i] = r
	}
	return rules, nil
}

func decodeRanges(raw any) ([]release.Range, error) {
	items, ok := arrayValue(raw)
	if !ok || len(items) == 0 || len(items) > release.MaxRangesPerRule {
		return nil, fmt.Errorf("must be a nonempty array of at most %d ranges", release.MaxRangesPerRule)
	}
	out := make([]release.Range, len(items))
	for i, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("range %d must be a table", i+1)
		}
		var rng release.Range
		for k, v := range obj {
			switch k {
			case "exact":
				s, ok := v.(string)
				if !ok {
					return nil, fmt.Errorf("range %d: exact must be a string", i+1)
				}
				rng.Exact = s
			case "min":
				s, ok := v.(string)
				if !ok {
					return nil, fmt.Errorf("range %d: min must be a string", i+1)
				}
				rng.Min = s
			case "max":
				s, ok := v.(string)
				if !ok {
					return nil, fmt.Errorf("range %d: max must be a string", i+1)
				}
				rng.Max = s
			case "min_exclusive":
				b, ok := v.(bool)
				if !ok {
					return nil, fmt.Errorf("range %d: min_exclusive must be a boolean", i+1)
				}
				rng.MinExclusive = b
			case "max_exclusive":
				b, ok := v.(bool)
				if !ok {
					return nil, fmt.Errorf("range %d: max_exclusive must be a boolean", i+1)
				}
				rng.MaxExclusive = b
			default:
				return nil, fmt.Errorf("range %d: unknown field %q", i+1, k)
			}
		}
		out[i] = rng
	}
	return out, nil
}

func decodeMatchOptions(raw any) (release.MatchOptions, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return release.MatchOptions{}, errors.New("options must be a table")
	}
	opts := release.MatchOptions{Scheme: release.SchemeNumeric}
	for k, v := range obj {
		switch k {
		case "scheme":
			s, ok := v.(string)
			if !ok {
				return release.MatchOptions{}, errors.New("scheme must be a string")
			}
			opts.Scheme = release.Scheme(s)
		case "platform":
			s, ok := v.(string)
			if !ok {
				return release.MatchOptions{}, errors.New("platform must be a string")
			}
			opts.Platform = s
		case "backport_risk":
			b, ok := v.(bool)
			if !ok {
				return release.MatchOptions{}, errors.New("backport_risk must be a boolean")
			}
			opts.BackportRisk = b
		case "evaluated_at":
			s, ok := v.(string)
			if !ok {
				return release.MatchOptions{}, errors.New("evaluated_at must be a string")
			}
			opts.EvaluatedAt = s
		case "release_published_date":
			s, ok := v.(string)
			if !ok {
				return release.MatchOptions{}, errors.New("release_published_date must be a string")
			}
			opts.ReleasePublishedDate = s
		default:
			return release.MatchOptions{}, fmt.Errorf("unknown option %q", k)
		}
	}
	return opts, nil
}

func releaseToMap(r release.Release) map[string]any {
	comps := make([]any, len(r.Components))
	for i, v := range r.Components {
		comps[i] = v
	}
	m := map[string]any{
		"raw":           r.Raw,
		"canonical":     r.Canonical,
		"scheme":        string(r.Scheme),
		"components":    comps,
		"backport_risk": r.BackportRisk,
	}
	if r.Branch != "" {
		m["branch"] = r.Branch
	}
	if r.BranchClass != "" {
		m["branch_class"] = r.BranchClass
	}
	if r.Prerelease != "" {
		m["prerelease"] = r.Prerelease
	}
	return m
}

func batchToMap(b release.BatchResult) map[string]any {
	results := make([]any, len(b.Results))
	for i, r := range b.Results {
		entry := map[string]any{
			"id":       r.ID,
			"outcome":  string(r.Outcome),
			"in_range": r.InRange,
			"reason":   r.Reason,
		}
		if r.MatchedRange > 0 {
			entry["matched_range"] = r.MatchedRange
		}
		results[i] = entry
	}
	return map[string]any{
		"release":           releaseToMap(b.Release),
		"matched_count":     b.MatchedCount,
		"not_matched_count": b.NotMatchedCount,
		"unknown_count":     b.UnknownCount,
		"in_range_count":    b.InRangeCount,
		"results":           results,
	}
}
