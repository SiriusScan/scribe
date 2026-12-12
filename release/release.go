// Package release provides pure, bounded numeric release parsing, comparison,
// and multi-rule range matching with explicit vendor semantics.
//
// It performs zero I/O, zero network calls, and never uses lexical ordering
// for numeric version components.
package release

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Scheme selects explicit product/vendor release parsing and comparison semantics.
type Scheme string

const (
	// SchemeNumeric parses dotted unsigned integer components (1..8 parts) with
	// optional trailing prerelease/qualifier metadata.
	SchemeNumeric Scheme = "numeric"
	// SchemeApacheHTTPD parses Apache HTTP Server upstream releases: exact
	// major.minor.patch tuples, 2.x odd-minor development branch classification,
	// and explicit prerelease/dev qualifier handling.
	SchemeApacheHTTPD Scheme = "apache-httpd"
	// SchemeNGINXOSS parses NGINX Open Source upstream releases: exact
	// major.minor.patch tuples with 1.x even-minor stable / odd-minor mainline
	// branch classification.
	SchemeNGINXOSS Scheme = "nginx-oss"
)

// Bounds keep pure evaluation finite for untrusted banners and large rule sets.
const (
	MaxReleaseBytes    = 128
	MaxComponents      = 8
	MaxRules           = 512
	MaxRangesPerRule   = 32
	MaxExcludesPerRule = 32
)

// Release is a validated, parsed product release.
type Release struct {
	Raw          string   `json:"raw"`
	Canonical    string   `json:"canonical"`
	Scheme       Scheme   `json:"scheme"`
	Components   []uint64 `json:"components"`
	Branch       string   `json:"branch,omitempty"`
	BranchClass  string   `json:"branch_class,omitempty"`
	Prerelease   string   `json:"prerelease,omitempty"`
	BackportRisk bool     `json:"backport_risk,omitempty"`
}

// Range defines one affected release interval or exact release match.
// Either Exact is set alone, or at least one of Min/Max is set.
type Range struct {
	Exact        string `json:"exact,omitempty"`
	Min          string `json:"min,omitempty"`
	MinExclusive bool   `json:"min_exclusive,omitempty"`
	Max          string `json:"max,omitempty"`
	MaxExclusive bool   `json:"max_exclusive,omitempty"`
}

// Rule describes one release-based condition (e.g. a CVE or lifecycle rule).
type Rule struct {
	ID                   string   `json:"id"`
	Branch               string   `json:"branch,omitempty"`
	Ranges               []Range  `json:"ranges"`
	Exclude              []string `json:"exclude,omitempty"`
	RequirePlatform      string   `json:"require_platform,omitempty"`
	HasUnverifiedPrereqs bool     `json:"has_unverified_prerequisites,omitempty"`
	// EndOfSupportDate is an optional YYYY-MM-DD upstream lifecycle cutoff.
	// When set, evaluation requires MatchOptions.EvaluatedAt (UTC RFC3339) and
	// matches only when the UTC observation date is strictly after the cutoff.
	EndOfSupportDate string `json:"end_of_support_date,omitempty"`
}

// MatchOptions carries observed context for evaluating one release against rules.
type MatchOptions struct {
	Scheme               Scheme `json:"scheme,omitempty"`
	Platform             string `json:"platform,omitempty"`
	BackportRisk         bool   `json:"backport_risk,omitempty"`
	EvaluatedAt          string `json:"evaluated_at,omitempty"`
	ReleasePublishedDate string `json:"release_published_date,omitempty"`
}

// Outcome classifies one rule evaluation against an observed release.
type Outcome string

const (
	OutcomeMatched    Outcome = "matched"
	OutcomeNotMatched Outcome = "not_matched"
	OutcomeUnknown    Outcome = "unknown"
)

// RuleMatch records the evaluation outcome for one rule.
type RuleMatch struct {
	ID           string  `json:"id"`
	Outcome      Outcome `json:"outcome"`
	InRange      bool    `json:"in_range"`
	MatchedRange int     `json:"matched_range,omitempty"`
	Reason       string  `json:"reason,omitempty"`
}

// BatchResult summarizes evaluating one observed release against many rules.
type BatchResult struct {
	Release         Release     `json:"release"`
	MatchedCount    int         `json:"matched_count"`
	NotMatchedCount int         `json:"not_matched_count"`
	UnknownCount    int         `json:"unknown_count"`
	InRangeCount    int         `json:"in_range_count"`
	Results         []RuleMatch `json:"results"`
}

// ValidScheme reports whether scheme is a supported explicit release scheme.
func ValidScheme(scheme Scheme) bool {
	return scheme == SchemeNumeric || scheme == SchemeApacheHTTPD || scheme == SchemeNGINXOSS
}

// Parse parses a release string under explicit scheme semantics.
func Parse(raw string, scheme Scheme) (Release, error) {
	if !ValidScheme(scheme) {
		return Release{}, fmt.Errorf("unsupported release scheme %q", scheme)
	}
	if raw == "" || len(raw) > MaxReleaseBytes {
		return Release{}, fmt.Errorf("release string must be 1..%d bytes", MaxReleaseBytes)
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 32 || c >= 127 {
			return Release{}, fmt.Errorf("release %q contains whitespace or non-ASCII bytes", raw)
		}
	}

	core := raw
	var prerelease string
	if idx := strings.IndexAny(raw, "-+"); idx >= 0 {
		core = raw[:idx]
		prerelease = raw[idx+1:]
		if prerelease == "" {
			return Release{}, fmt.Errorf("release %q has empty prerelease or build qualifier", raw)
		}
		for i := 0; i < len(prerelease); i++ {
			c := prerelease[i]
			valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == '+'
			if !valid {
				return Release{}, fmt.Errorf("release %q has invalid qualifier character", raw)
			}
		}
	}
	if core == "" {
		return Release{}, fmt.Errorf("release %q has empty numeric core", raw)
	}

	parts := strings.Split(core, ".")
	if len(parts) > MaxComponents {
		return Release{}, fmt.Errorf("release %q exceeds %d numeric components", raw, MaxComponents)
	}
	if (scheme == SchemeApacheHTTPD || scheme == SchemeNGINXOSS) && len(parts) != 3 {
		return Release{}, fmt.Errorf("%s release %q must have exact major.minor.patch components", scheme, raw)
	}

	comps := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return Release{}, fmt.Errorf("release %q contains empty numeric component", raw)
		}
		if len(part) > 1 && part[0] == '0' {
			return Release{}, fmt.Errorf("release %q contains ambiguous leading zero in component %q", raw, part)
		}
		for j := 0; j < len(part); j++ {
			if part[j] < '0' || part[j] > '9' {
				return Release{}, fmt.Errorf("release %q contains non-digit component %q", raw, part)
			}
		}
		v, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return Release{}, fmt.Errorf("release %q component %q overflows uint64", raw, part)
		}
		comps[i] = v
	}

	rel := Release{
		Raw:        raw,
		Canonical:  core,
		Scheme:     scheme,
		Components: comps,
		Prerelease: prerelease,
	}
	if len(comps) >= 2 {
		rel.Branch = strconv.FormatUint(comps[0], 10) + "." + strconv.FormatUint(comps[1], 10)
	}
	if scheme == SchemeApacheHTTPD {
		rel.BranchClass = apacheBranchClass(comps[0], comps[1])
	} else if scheme == SchemeNGINXOSS {
		rel.BranchClass = nginxOSSBranchClass(comps[0], comps[1])
	}
	return rel, nil
}

func nginxOSSBranchClass(major, minor uint64) string {
	switch major {
	case 1:
		if minor%2 == 0 {
			return "stable"
		}
		return "mainline"
	case 0:
		return "legacy"
	default:
		return "unknown"
	}
}

func apacheBranchClass(major, minor uint64) string {
	switch major {
	case 2:
		if minor%2 == 0 {
			return "ga"
		}
		return "development"
	case 1:
		if minor == 3 {
			return "ga"
		}
		return "legacy"
	default:
		return "unknown"
	}
}

// Compare orders two parsed releases strictly by numeric components.
// Prereleases sort strictly before the matching GA release; distinct
// prerelease qualifiers on equal numeric components return an error rather
// than falling back to ambiguous lexical ordering.
func Compare(a, b Release) (int, error) {
	if !ValidScheme(a.Scheme) || a.Scheme != b.Scheme {
		return 0, fmt.Errorf("incompatible release schemes %q and %q", a.Scheme, b.Scheme)
	}
	if len(a.Components) == 0 || len(b.Components) == 0 {
		return 0, errors.New("cannot compare unparsed release")
	}
	if c := compareComponents(a.Components, b.Components); c != 0 {
		return c, nil
	}
	if a.Prerelease == b.Prerelease {
		return 0, nil
	}
	if a.Prerelease != "" && b.Prerelease == "" {
		return -1, nil
	}
	if a.Prerelease == "" && b.Prerelease != "" {
		return 1, nil
	}
	return 0, fmt.Errorf("cannot order distinct prerelease qualifiers %q and %q without vendor rules", a.Prerelease, b.Prerelease)
}

// CompareStrings parses and compares two release strings under scheme.
func CompareStrings(a, b string, scheme Scheme) (int, error) {
	ra, err := Parse(a, scheme)
	if err != nil {
		return 0, err
	}
	rb, err := Parse(b, scheme)
	if err != nil {
		return 0, err
	}
	return Compare(ra, rb)
}

func compareComponents(a, b []uint64) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		var av, bv uint64
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

type compiledRange struct {
	hasExact     bool
	exact        []uint64
	hasMin       bool
	min          []uint64
	minExclusive bool
	hasMax       bool
	max          []uint64
	maxExclusive bool
}

func (cr compiledRange) matches(comps []uint64) bool {
	if cr.hasExact {
		return compareComponents(comps, cr.exact) == 0
	}
	if cr.hasMin {
		c := compareComponents(comps, cr.min)
		if c < 0 || (c == 0 && cr.minExclusive) {
			return false
		}
	}
	if cr.hasMax {
		c := compareComponents(comps, cr.max)
		if c > 0 || (c == 0 && cr.maxExclusive) {
			return false
		}
	}
	return true
}

type compiledRule struct {
	id                   string
	branch               string
	ranges               []compiledRange
	exclude              [][]uint64
	requirePlatform      string
	hasUnverifiedPrereqs bool
	endOfSupportDate     string
}

func validateCalendarDate(dateStr string) bool {
	if len(dateStr) != 10 || dateStr[4] != '-' || dateStr[7] != '-' {
		return false
	}
	t, err := time.Parse("2006-01-02", dateStr)
	return err == nil && t.Format("2006-01-02") == dateStr
}

func parseEvaluatedUTCDate(raw string) (string, bool) {
	if raw == "" || !strings.HasSuffix(raw, "Z") {
		return "", false
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return "", false
	}
	return t.UTC().Format("2006-01-02"), true
}

// RuleSet is an immutable, pre-validated set of release rules for fast
// repeated evaluation against observed releases.
type RuleSet struct {
	scheme Scheme
	rules  []compiledRule
}

// CompileRules validates and compiles rules once under an explicit scheme.
func CompileRules(rules []Rule, scheme Scheme) (*RuleSet, error) {
	if !ValidScheme(scheme) {
		return nil, fmt.Errorf("unsupported release scheme %q", scheme)
	}
	if len(rules) > MaxRules {
		return nil, fmt.Errorf("rule count %d exceeds maximum %d", len(rules), MaxRules)
	}
	compiled := make([]compiledRule, len(rules))
	seen := make(map[string]struct{}, len(rules))
	for i, rule := range rules {
		if rule.ID == "" || len(rule.ID) > 96 {
			return nil, fmt.Errorf("rule %d: id must be 1..96 bytes", i)
		}
		if _, dup := seen[rule.ID]; dup {
			return nil, fmt.Errorf("duplicate rule id %q", rule.ID)
		}
		seen[rule.ID] = struct{}{}

		if rule.Branch != "" {
			if _, err := Parse(rule.Branch, SchemeNumeric); err != nil {
				return nil, fmt.Errorf("rule %q: invalid branch %q: %w", rule.ID, rule.Branch, err)
			}
		}
		if len(rule.Ranges) == 0 || len(rule.Ranges) > MaxRangesPerRule {
			return nil, fmt.Errorf("rule %q: must define 1..%d ranges", rule.ID, MaxRangesPerRule)
		}
		if len(rule.Exclude) > MaxExcludesPerRule {
			return nil, fmt.Errorf("rule %q: exclude count exceeds %d", rule.ID, MaxExcludesPerRule)
		}

		cranges := make([]compiledRange, len(rule.Ranges))
		for j, r := range rule.Ranges {
			cr, err := compileRange(r, scheme)
			if err != nil {
				return nil, fmt.Errorf("rule %q range %d: %w", rule.ID, j, err)
			}
			cranges[j] = cr
		}

		var excludes [][]uint64
		if len(rule.Exclude) > 0 {
			excludes = make([][]uint64, len(rule.Exclude))
			for j, ex := range rule.Exclude {
				parsed, err := Parse(ex, scheme)
				if err != nil {
					return nil, fmt.Errorf("rule %q exclude %d: %w", rule.ID, j, err)
				}
				if parsed.Prerelease != "" {
					return nil, fmt.Errorf("rule %q exclude %d: prerelease bounds are unsupported", rule.ID, j)
				}
				excludes[j] = parsed.Components
			}
		}

		if rule.EndOfSupportDate != "" && !validateCalendarDate(rule.EndOfSupportDate) {
			return nil, fmt.Errorf("rule %q: invalid end_of_support_date %q (expected YYYY-MM-DD)", rule.ID, rule.EndOfSupportDate)
		}

		compiled[i] = compiledRule{
			id:                   rule.ID,
			branch:               rule.Branch,
			ranges:               cranges,
			exclude:              excludes,
			requirePlatform:      strings.ToLower(strings.TrimSpace(rule.RequirePlatform)),
			hasUnverifiedPrereqs: rule.HasUnverifiedPrereqs,
			endOfSupportDate:     rule.EndOfSupportDate,
		}
	}
	return &RuleSet{scheme: scheme, rules: compiled}, nil
}

func compileRange(r Range, scheme Scheme) (compiledRange, error) {
	if r.Exact != "" {
		if r.Min != "" || r.Max != "" || r.MinExclusive || r.MaxExclusive {
			return compiledRange{}, errors.New("exact range cannot also specify min/max bounds")
		}
		parsed, err := Parse(r.Exact, scheme)
		if err != nil {
			return compiledRange{}, err
		}
		if parsed.Prerelease != "" {
			return compiledRange{}, errors.New("prerelease bounds are unsupported in exact range")
		}
		return compiledRange{hasExact: true, exact: parsed.Components}, nil
	}
	if r.Min == "" && r.Max == "" {
		return compiledRange{}, errors.New("range must specify exact, min, or max")
	}
	if r.MinExclusive && r.Min == "" {
		return compiledRange{}, errors.New("min_exclusive requires min")
	}
	if r.MaxExclusive && r.Max == "" {
		return compiledRange{}, errors.New("max_exclusive requires max")
	}
	var cr compiledRange
	if r.Min != "" {
		parsed, err := Parse(r.Min, scheme)
		if err != nil {
			return compiledRange{}, err
		}
		if parsed.Prerelease != "" {
			return compiledRange{}, errors.New("prerelease bounds are unsupported in min range")
		}
		cr.hasMin = true
		cr.min = parsed.Components
		cr.minExclusive = r.MinExclusive
	}
	if r.Max != "" {
		parsed, err := Parse(r.Max, scheme)
		if err != nil {
			return compiledRange{}, err
		}
		if parsed.Prerelease != "" {
			return compiledRange{}, errors.New("prerelease bounds are unsupported in max range")
		}
		cr.hasMax = true
		cr.max = parsed.Components
		cr.maxExclusive = r.MaxExclusive
	}
	if cr.hasMin && cr.hasMax {
		c := compareComponents(cr.min, cr.max)
		if c > 0 || (c == 0 && (cr.minExclusive || cr.maxExclusive)) {
			return compiledRange{}, fmt.Errorf("reversed or empty range (%s..%s)", r.Min, r.Max)
		}
	}
	return cr, nil
}

// Match parses rawRelease once and evaluates every compiled rule locally.
func (rs *RuleSet) Match(rawRelease string, opts MatchOptions) (BatchResult, error) {
	if rs == nil {
		return BatchResult{}, errors.New("compiled rule set is required")
	}
	if opts.Scheme != "" && opts.Scheme != rs.scheme {
		return BatchResult{}, fmt.Errorf("options scheme %q does not match rule set scheme %q", opts.Scheme, rs.scheme)
	}
	rel, err := Parse(rawRelease, rs.scheme)
	if err != nil {
		return BatchResult{}, err
	}
	rel.BackportRisk = opts.BackportRisk
	platform := strings.ToLower(strings.TrimSpace(opts.Platform))

	evalDate, evalValid := "", false
	if opts.EvaluatedAt != "" {
		evalDate, evalValid = parseEvaluatedUTCDate(opts.EvaluatedAt)
	}
	pubDate := ""
	if opts.ReleasePublishedDate != "" && validateCalendarDate(opts.ReleasePublishedDate) {
		pubDate = opts.ReleasePublishedDate
	}

	out := BatchResult{
		Release: rel,
		Results: make([]RuleMatch, len(rs.rules)),
	}
	for i := range rs.rules {
		rm := evaluateCompiledRule(&rs.rules[i], rel, platform, rs.scheme, opts.EvaluatedAt != "", evalDate, evalValid, pubDate)
		out.Results[i] = rm
		if rm.InRange {
			out.InRangeCount++
		}
		switch rm.Outcome {
		case OutcomeMatched:
			out.MatchedCount++
		case OutcomeNotMatched:
			out.NotMatchedCount++
		case OutcomeUnknown:
			out.UnknownCount++
		}
	}
	return out, nil
}

func evaluateCompiledRule(rule *compiledRule, rel Release, platform string, scheme Scheme, hasEvaluatedAt bool, evalDate string, evalValid bool, pubDate string) RuleMatch {
	if rule.branch != "" && rel.Branch != rule.branch {
		return RuleMatch{ID: rule.id, Outcome: OutcomeNotMatched, Reason: "branch_mismatch"}
	}
	if rel.Prerelease != "" {
		return RuleMatch{ID: rule.id, Outcome: OutcomeUnknown, Reason: "prerelease_ambiguous"}
	}
	if scheme == SchemeApacheHTTPD && rel.BranchClass == "development" {
		return RuleMatch{ID: rule.id, Outcome: OutcomeUnknown, Reason: "development_branch"}
	}
	for _, ex := range rule.exclude {
		if compareComponents(rel.Components, ex) == 0 {
			return RuleMatch{ID: rule.id, Outcome: OutcomeNotMatched, Reason: "release_excluded"}
		}
	}

	matchedRange := 0
	for idx := range rule.ranges {
		if rule.ranges[idx].matches(rel.Components) {
			matchedRange = idx + 1
			break
		}
	}
	if matchedRange == 0 {
		return RuleMatch{ID: rule.id, Outcome: OutcomeNotMatched, Reason: "release_outside_range"}
	}

	if rule.requirePlatform != "" {
		if platform != "" && platform != "unknown" && platform != rule.requirePlatform {
			return RuleMatch{ID: rule.id, Outcome: OutcomeNotMatched, InRange: true, MatchedRange: matchedRange, Reason: "platform_mismatch"}
		}
	}
	if rel.BackportRisk {
		return RuleMatch{ID: rule.id, Outcome: OutcomeUnknown, InRange: true, MatchedRange: matchedRange, Reason: "vendor_backport_unverified"}
	}
	if rule.requirePlatform != "" && (platform == "" || platform == "unknown") {
		return RuleMatch{ID: rule.id, Outcome: OutcomeUnknown, InRange: true, MatchedRange: matchedRange, Reason: "platform_unknown"}
	}
	if rule.hasUnverifiedPrereqs {
		return RuleMatch{ID: rule.id, Outcome: OutcomeUnknown, InRange: true, MatchedRange: matchedRange, Reason: "prerequisites_unverified"}
	}
	if rule.endOfSupportDate != "" {
		if !hasEvaluatedAt {
			return RuleMatch{ID: rule.id, Outcome: OutcomeUnknown, InRange: true, MatchedRange: matchedRange, Reason: "missing_clock"}
		}
		if !evalValid {
			return RuleMatch{ID: rule.id, Outcome: OutcomeUnknown, InRange: true, MatchedRange: matchedRange, Reason: "invalid_clock"}
		}
		if pubDate != "" && evalDate < pubDate {
			return RuleMatch{ID: rule.id, Outcome: OutcomeUnknown, InRange: true, MatchedRange: matchedRange, Reason: "clock_before_release"}
		}
		if evalDate < rule.endOfSupportDate {
			return RuleMatch{ID: rule.id, Outcome: OutcomeNotMatched, InRange: true, MatchedRange: matchedRange, Reason: "before_end_of_support"}
		}
		if evalDate == rule.endOfSupportDate {
			return RuleMatch{ID: rule.id, Outcome: OutcomeUnknown, InRange: true, MatchedRange: matchedRange, Reason: "on_end_of_support_boundary"}
		}
		return RuleMatch{ID: rule.id, Outcome: OutcomeMatched, InRange: true, MatchedRange: matchedRange, Reason: "past_end_of_support"}
	}
	return RuleMatch{ID: rule.id, Outcome: OutcomeMatched, InRange: true, MatchedRange: matchedRange, Reason: "release_in_range"}
}

// MatchRules validates rules, parses rawRelease once, and evaluates all rules locally.
func MatchRules(rawRelease string, rules []Rule, opts MatchOptions) (BatchResult, error) {
	scheme := opts.Scheme
	if scheme == "" {
		scheme = SchemeNumeric
	}
	rs, err := CompileRules(rules, scheme)
	if err != nil {
		return BatchResult{}, err
	}
	opts.Scheme = scheme
	return rs.Match(rawRelease, opts)
}
