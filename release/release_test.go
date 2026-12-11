package release

import (
	"fmt"
	"testing"
)

func TestNumericOrderingNeverLexical(t *testing.T) {
	ordered := []string{"1.3.42", "2.0.65", "2.2.9", "2.2.10", "2.2.34", "2.4.0", "2.4.9", "2.4.10", "2.4.49", "2.4.50", "2.4.67", "2.4.100"}
	for i := 0; i < len(ordered); i++ {
		for j := 0; j < len(ordered); j++ {
			got, err := CompareStrings(ordered[i], ordered[j], SchemeApacheHTTPD)
			if err != nil {
				t.Fatalf("CompareStrings(%q, %q): %v", ordered[i], ordered[j], err)
			}
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got != want {
				t.Fatalf("CompareStrings(%q, %q) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
}

func TestParseValidationAndVendorSemantics(t *testing.T) {
	rel, err := Parse("2.4.49", SchemeApacheHTTPD)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Branch != "2.4" || rel.BranchClass != "ga" || rel.Prerelease != "" {
		t.Fatalf("unexpected apache release: %+v", rel)
	}

	dev, err := Parse("2.3.16", SchemeApacheHTTPD)
	if err != nil {
		t.Fatal(err)
	}
	if dev.Branch != "2.3" || dev.BranchClass != "development" {
		t.Fatalf("unexpected dev branch: %+v", dev)
	}

	pre, err := Parse("2.4.50-rc1", SchemeApacheHTTPD)
	if err != nil {
		t.Fatal(err)
	}
	if pre.Prerelease != "rc1" {
		t.Fatalf("expected prerelease rc1, got %+v", pre)
	}
	ga, _ := Parse("2.4.50", SchemeApacheHTTPD)
	if cmp, err := Compare(pre, ga); err != nil || cmp != -1 {
		t.Fatalf("prerelease should sort before GA: cmp=%d err=%v", cmp, err)
	}
	pre2, _ := Parse("2.4.50-beta1", SchemeApacheHTTPD)
	if _, err := Compare(pre, pre2); err == nil {
		t.Fatal("distinct arbitrary prerelease tags must not silently order lexically")
	}

	for _, bad := range []string{"", "2", "2.4", "2.4.49.1", "v2.4.49", "2.04.49", "2.4.-1", "2.4.49 ", "2.4.49-", "2.4.49+bad$tag"} {
		if _, err := Parse(bad, SchemeApacheHTTPD); err == nil {
			t.Errorf("apache-httpd accepted invalid release %q", bad)
		}
	}

	// SchemeNumeric allows 1..8 components and zero-extends missing trailing components.
	if cmp, err := CompareStrings("2.4", "2.4.0", SchemeNumeric); err != nil || cmp != 0 {
		t.Fatalf("2.4 vs 2.4.0 = %d, %v", cmp, err)
	}
	if cmp, err := CompareStrings("10.0.19045.9", "10.0.19045.10", SchemeNumeric); err != nil || cmp != -1 {
		t.Fatalf("4-component numeric compare failed: %d, %v", cmp, err)
	}
}

func TestMatchRulesSemantics(t *testing.T) {
	rules := apacheFixtureRules()

	t.Run("upstream 2.4.49 unix matches core rules and keeps prereq rules unknown", func(t *testing.T) {
		res, err := MatchRules("2.4.49", rules, MatchOptions{Scheme: SchemeApacheHTTPD, Platform: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		byID := indexResults(res.Results)
		for _, id := range []string{"CVE-2021-41773", "CVE-2021-42013", "CVE-2022-22720", "CVE-2023-38709", "CVE-2024-38476", "CVE-2024-42516"} {
			if byID[id].Outcome != OutcomeMatched || !byID[id].InRange {
				t.Errorf("%s: got %+v, want matched", id, byID[id])
			}
		}
		// Platform mismatch: Windows-only rule does not match Unix.
		if byID["CVE-2026-59685"].Outcome != OutcomeNotMatched || byID["CVE-2026-59685"].Reason != "platform_mismatch" {
			t.Errorf("windows rule on unix: %+v", byID["CVE-2026-59685"])
		}
		// Prereq-gated rule in range stays unknown.
		if byID["CVE-2024-38475"].Outcome != OutcomeUnknown || !byID["CVE-2024-38475"].InRange || byID["CVE-2024-38475"].Reason != "prerequisites_unverified" {
			t.Errorf("prereq rule: %+v", byID["CVE-2024-38475"])
		}
		// Range-excluded / outside-range rules stay not_matched.
		if byID["CVE-2024-40725"].Outcome != OutcomeNotMatched || byID["CVE-2026-119618"].Outcome != OutcomeNotMatched || byID["upstream-eol"].Outcome != OutcomeNotMatched {
			t.Errorf("unexpected match on non-applicable rules: %+v", byID)
		}
	})

	t.Run("vendor backport turns every in-range match into unknown", func(t *testing.T) {
		res, err := MatchRules("2.4.49", rules, MatchOptions{Scheme: SchemeApacheHTTPD, Platform: "unix", BackportRisk: true})
		if err != nil {
			t.Fatal(err)
		}
		if res.MatchedCount != 0 {
			t.Fatalf("backport risk must emit zero matched outcomes, got %d", res.MatchedCount)
		}
		byID := indexResults(res.Results)
		if byID["CVE-2021-41773"].Outcome != OutcomeUnknown || byID["CVE-2021-41773"].Reason != "vendor_backport_unverified" {
			t.Fatalf("CVE-2021-41773 = %+v", byID["CVE-2021-41773"])
		}
	})

	t.Run("windows rule matches on windows, unknown when platform unknown", func(t *testing.T) {
		winRes, err := MatchRules("2.4.68", rules, MatchOptions{Scheme: SchemeApacheHTTPD, Platform: "windows"})
		if err != nil {
			t.Fatal(err)
		}
		if got := indexResults(winRes.Results)["CVE-2026-59685"]; got.Outcome != OutcomeMatched {
			t.Fatalf("windows on windows = %+v", got)
		}

		unkRes, err := MatchRules("2.4.68", rules, MatchOptions{Scheme: SchemeApacheHTTPD, Platform: "unknown"})
		if err != nil {
			t.Fatal(err)
		}
		if got := indexResults(unkRes.Results)["CVE-2026-59685"]; got.Outcome != OutcomeUnknown || got.Reason != "platform_unknown" {
			t.Fatalf("windows on unknown platform = %+v", got)
		}
	})

	t.Run("EOL 2.2.34 matches lifecycle rule only and never 2.4.x CVEs", func(t *testing.T) {
		res, err := MatchRules("2.2.34", rules, MatchOptions{Scheme: SchemeApacheHTTPD, Platform: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		if res.MatchedCount != 1 {
			t.Fatalf("expected exactly 1 match (upstream-eol), got %d: %+v", res.MatchedCount, res.Results)
		}
		byID := indexResults(res.Results)
		if byID["upstream-eol"].Outcome != OutcomeMatched || byID["upstream-eol"].MatchedRange != 1 {
			t.Fatalf("upstream-eol = %+v", byID["upstream-eol"])
		}
		if byID["CVE-2022-22720"].Outcome != OutcomeNotMatched || byID["CVE-2022-22720"].Reason != "branch_mismatch" {
			t.Fatalf("2.4 rule on 2.2 = %+v", byID["CVE-2022-22720"])
		}
	})

	t.Run("prerelease and dev branches stay unknown", func(t *testing.T) {
		for _, tc := range []struct {
			ver    string
			reason string
		}{
			{"2.4.49-rc1", "prerelease_ambiguous"},
			{"2.3.16", "development_branch"},
		} {
			res, err := MatchRules(tc.ver, rules, MatchOptions{Scheme: SchemeApacheHTTPD, Platform: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			if res.MatchedCount != 0 {
				t.Fatalf("%s matched %d rules", tc.ver, res.MatchedCount)
			}
			byID := indexResults(res.Results)
			if tc.ver == "2.4.49-rc1" && byID["CVE-2021-41773"].Reason != tc.reason {
				t.Fatalf("got %+v", byID["CVE-2021-41773"])
			}
			if tc.ver == "2.3.16" && byID["upstream-eol"].Reason != tc.reason {
				t.Fatalf("got %+v", byID["upstream-eol"])
			}
		}
	})
}

func TestRuleValidationRejectsInvalidSpecs(t *testing.T) {
	badRules := [][]Rule{
		{{ID: "", Ranges: []Range{{Exact: "2.4.49"}}}},
		{{ID: "dup", Ranges: []Range{{Exact: "2.4.49"}}}, {ID: "dup", Ranges: []Range{{Exact: "2.4.50"}}}},
		{{ID: "empty-ranges"}},
		{{ID: "reversed", Ranges: []Range{{Min: "2.4.50", Max: "2.4.49"}}}},
		{{ID: "empty-point", Ranges: []Range{{Min: "2.4.49", Max: "2.4.49", MaxExclusive: true}}}},
		{{ID: "exact-and-min", Ranges: []Range{{Exact: "2.4.49", Min: "2.4.0"}}}},
		{{ID: "excl-without-bound", Ranges: []Range{{Min: "2.4.0", MaxExclusive: true}}}},
	}
	for i, rules := range badRules {
		if _, err := CompileRules(rules, SchemeApacheHTTPD); err == nil {
			t.Errorf("case %d unexpectedly compiled", i)
		}
	}
	for _, badDate := range []string{"2026-02-30", "2026-4-14", "2026/04/14", "not-a-date"} {
		if _, err := CompileRules([]Rule{{ID: "bad-date", Ranges: []Range{{Exact: "1.28.3"}}, EndOfSupportDate: badDate}}, SchemeNGINXOSS); err == nil {
			t.Errorf("invalid end_of_support_date %q unexpectedly compiled", badDate)
		}
	}
}

func TestNGINXOSSSchemeAndLifecycleDateBoundaries(t *testing.T) {
	stable, err := Parse("1.30.9", SchemeNGINXOSS)
	if err != nil || stable.Branch != "1.30" || stable.BranchClass != "stable" {
		t.Fatalf("stable = %+v, err=%v", stable, err)
	}
	mainline, err := Parse("1.31.11", SchemeNGINXOSS)
	if err != nil || mainline.Branch != "1.31" || mainline.BranchClass != "mainline" {
		t.Fatalf("mainline = %+v, err=%v", mainline, err)
	}
	if _, err := Parse("1.28", SchemeNGINXOSS); err == nil {
		t.Fatal("truncated nginx version must fail")
	}

	rules := []Rule{{
		ID:               "nginx-1.28-eol",
		Branch:           "1.28",
		Ranges:           []Range{{Min: "1.28.0", Max: "1.28.3"}},
		EndOfSupportDate: "2026-04-14",
	}}
	for _, tc := range []struct {
		name        string
		evaluatedAt string
		pubDate     string
		wantOutcome Outcome
		wantReason  string
	}{
		{"missing clock", "", "2026-03-24", OutcomeUnknown, "missing_clock"},
		{"non-UTC clock", "2026-04-15T12:00:00+02:00", "2026-03-24", OutcomeUnknown, "invalid_clock"},
		{"malformed clock", "2026-04-15", "2026-03-24", OutcomeUnknown, "invalid_clock"},
		{"clock before release publication", "2026-03-23T23:59:59Z", "2026-03-24", OutcomeUnknown, "clock_before_release"},
		{"before EOL cutoff", "2026-04-13T23:59:59Z", "2026-03-24", OutcomeNotMatched, "before_end_of_support"},
		{"on exact EOL cutoff day", "2026-04-14T12:00:00Z", "2026-03-24", OutcomeUnknown, "on_end_of_support_boundary"},
		{"strictly after EOL cutoff", "2026-04-15T00:00:00Z", "2026-03-24", OutcomeMatched, "past_end_of_support"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := MatchRules("1.28.3", rules, MatchOptions{
				Scheme:               SchemeNGINXOSS,
				EvaluatedAt:          tc.evaluatedAt,
				ReleasePublishedDate: tc.pubDate,
			})
			if err != nil {
				t.Fatal(err)
			}
			got := res.Results[0]
			if got.Outcome != tc.wantOutcome || got.Reason != tc.wantReason {
				t.Fatalf("got %+v, want outcome=%s reason=%s", got, tc.wantOutcome, tc.wantReason)
			}
		})
	}
}

func indexResults(results []RuleMatch) map[string]RuleMatch {
	m := make(map[string]RuleMatch, len(results))
	for _, r := range results {
		m[r.ID] = r
	}
	return m
}

func apacheFixtureRules() []Rule {
	return []Rule{
		{ID: "upstream-eol", Ranges: []Range{
			{Min: "2.2.0", Max: "2.3.0", MaxExclusive: true},
			{Min: "2.0.0", Max: "2.1.0", MaxExclusive: true},
			{Min: "1.3.0", Max: "1.4.0", MaxExclusive: true},
		}},
		{ID: "CVE-2021-41773", Branch: "2.4", Ranges: []Range{{Exact: "2.4.49"}}},
		{ID: "CVE-2021-42013", Branch: "2.4", Ranges: []Range{{Exact: "2.4.49"}, {Exact: "2.4.50"}}},
		{ID: "CVE-2022-22720", Branch: "2.4", Ranges: []Range{{Min: "2.4.0", Max: "2.4.53", MaxExclusive: true}}},
		{ID: "CVE-2023-38709", Branch: "2.4", Ranges: []Range{{Min: "2.4.0", Max: "2.4.59", MaxExclusive: true}}},
		{ID: "CVE-2024-38476", Branch: "2.4", Ranges: []Range{{Min: "2.4.0", Max: "2.4.60", MaxExclusive: true}}},
		{ID: "CVE-2024-40725", Branch: "2.4", Ranges: []Range{{Min: "2.4.60", Max: "2.4.61"}}},
		{ID: "CVE-2024-42516", Branch: "2.4", Ranges: []Range{{Min: "2.4.0", Max: "2.4.64", MaxExclusive: true}}},
		{ID: "CVE-2026-59685", Branch: "2.4", Ranges: []Range{{Min: "2.4.0", Max: "2.4.69", MaxExclusive: true}}, RequirePlatform: "windows"},
		{ID: "CVE-2024-38475", Branch: "2.4", Ranges: []Range{{Min: "2.4.0", Max: "2.4.60", MaxExclusive: true}}, HasUnverifiedPrereqs: true},
		{ID: "CVE-2026-119618", Branch: "2.4", Ranges: []Range{{Min: "2.4.55", Max: "2.4.71", MaxExclusive: true}}, HasUnverifiedPrereqs: true},
	}
}

func makeSyntheticRules(n int) []Rule {
	base := apacheFixtureRules()
	rules := make([]Rule, 0, n)
	rules = append(rules, base...)
	for i := len(rules); i < n; i++ {
		rules = append(rules, Rule{
			ID:     fmt.Sprintf("CVE-2026-%05d", 10000+i),
			Branch: "2.4",
			Ranges: []Range{{Min: "2.4.0", Max: fmt.Sprintf("2.4.%d", 40+(i%35)), MaxExclusive: true}},
		})
	}
	return rules[:n]
}

func BenchmarkCompiledRuleSetMatch(b *testing.B) {
	for _, count := range []int{21, 100} {
		rules := makeSyntheticRules(count)
		rs, err := CompileRules(rules, SchemeApacheHTTPD)
		if err != nil {
			b.Fatal(err)
		}
		opts := MatchOptions{Scheme: SchemeApacheHTTPD, Platform: "unix"}
		b.Run(fmt.Sprintf("%d_rules", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				res, err := rs.Match("2.4.49", opts)
				if err != nil || len(res.Results) != count {
					b.Fatalf("len=%d err=%v", len(res.Results), err)
				}
			}
		})
	}
}

func BenchmarkMatchRulesOneReleaseManyRules(b *testing.B) {
	for _, count := range []int{21, 100} {
		rules := makeSyntheticRules(count)
		opts := MatchOptions{Scheme: SchemeApacheHTTPD, Platform: "unix"}
		b.Run(fmt.Sprintf("%d_rules", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				res, err := MatchRules("2.4.49", rules, opts)
				if err != nil || len(res.Results) != count {
					b.Fatalf("len=%d err=%v", len(res.Results), err)
				}
			}
		})
	}
}
