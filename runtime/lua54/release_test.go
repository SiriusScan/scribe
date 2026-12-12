package lua54

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/SiriusScan/scribe"
)

func TestLuaReleaseLibraryAndIsolation(t *testing.T) {
	r := native(t, Options{})

	source := `
local rel = require("release")
return {
  api_version = 1,
  action = function()
    assert(rel == release)
    local p, perr = rel.parse("2.4.49", "apache-httpd")
    assert(p and not perr)
    assert(p.branch == "2.4" and p.branch_class == "ga" and p.components[3] == 49)

    local bad, berr = rel.parse("2.4", "apache-httpd")
    assert(bad == nil and type(berr) == "string")

    assert(rel.compare("2.4.9", "2.4.10", "apache-httpd") == -1)
    assert(rel.compare("2.4.100", "2.4.49", "apache-httpd") == 1)

    local rules = {
      { id = "CVE-2021-41773", branch = "2.4", ranges = { { exact = "2.4.49" } } },
      { id = "CVE-2021-42013", branch = "2.4", ranges = { { exact = "2.4.49" }, { exact = "2.4.50" } } },
      { id = "CVE-2026-59685", branch = "2.4", ranges = { { min = "2.4.0", max = "2.4.69", max_exclusive = true } }, require_platform = "windows" },
      { id = "CVE-2024-38475", branch = "2.4", ranges = { { min = "2.4.0", max = "2.4.60", max_exclusive = true } }, has_unverified_prerequisites = true },
    }
    local res, merr = rel.match_rules("2.4.49", rules, { scheme = "apache-httpd", platform = "unix", backport_risk = false })
    assert(res and not merr)
    assert(res.matched_count == 2 and res.unknown_count == 1 and res.not_matched_count == 1)

    local bp = rel.match_rules("2.4.49", rules, { scheme = "apache-httpd", platform = "unix", backport_risk = true })
    assert(bp.matched_count == 0 and bp.unknown_count == 3)

    -- Mutate library table inside invocation; next invocation must stay isolated.
    release.parse = nil
    release.extra = "leaked"
    return { data = { matched = res.matched_count, backport_matched = bp.matched_count } }
  end,
}`
	out, err := r.Execute(context.Background(), task(scribe.Sirius, source))
	if err != nil {
		t.Fatal(err)
	}
	data := out.Data.(map[string]any)
	if data["matched"] != int64(2) || data["backport_matched"] != int64(0) {
		t.Fatalf("unexpected data: %+v", data)
	}

	// Verify invocation isolation.
	checkIso := `return { api_version = 1, action = function() assert(type(release.parse) == "function" and release.extra == nil); return { data = true } end }`
	out2, err := r.Execute(context.Background(), task(scribe.Sirius, checkIso))
	if err != nil || out2.Data != true {
		t.Fatalf("isolation failed: out=%+v err=%v", out2, err)
	}

	// Verify static Check accepts valid release calls and rejects unknown members.
	validCheck := `local rel = require("release")
return { api_version = 1, action = function()
  local p = rel.parse("2.4.49", "apache-httpd")
  local c = rel.compare("2.4.9", "2.4.10", "apache-httpd")
  local m = rel.match_rules("2.4.49", {{ id = "r1", ranges = {{ exact = "2.4.49" }} }}, { scheme = "apache-httpd" })
  local b = m.release.branch
  return { data = { p = p, c = c, m = m, b = b } }
end }`
	if err := Check(scribe.Script{ID: "ok", Dialect: scribe.Sirius, Source: []byte(validCheck)}); err != nil {
		t.Fatalf("Check rejected valid release script: %v", err)
	}
	if err := Check(scribe.Script{ID: "bad", Dialect: scribe.Sirius, Source: []byte(`return {api_version=1,action=function() return release.nonexistent() end}`)}); err == nil || !strings.Contains(err.Error(), "unsupported API release.nonexistent") {
		t.Fatalf("Check did not reject unknown release member: %v", err)
	}
	// NSE dialect does not expose the native release module.
	if err := Check(scribe.Script{ID: "nse", Dialect: scribe.NSE, Source: []byte(`local r = require("release")`)}); err == nil {
		t.Fatal("NSE dialect should not expose release module")
	}

	// Verify nginx-oss scheme and UTC date boundaries / missing clock in Lua.
	nginxSource := `
return {
  api_version = 1,
  action = function()
    local rules = {
      { id = "nginx-1.28-eol", branch = "1.28", ranges = { { min = "1.28.0", max = "1.28.3" } }, end_of_support_date = "2026-04-14" },
    }
    local noClock = release.match_rules("1.28.3", rules, { scheme = "nginx-oss", release_published_date = "2026-03-24" })
    assert(noClock.results[1].outcome == "unknown" and noClock.results[1].reason == "missing_clock")
    local before = release.match_rules("1.28.3", rules, { scheme = "nginx-oss", evaluated_at = "2026-04-13T12:00:00Z", release_published_date = "2026-03-24" })
    assert(before.results[1].outcome == "not_matched" and before.results[1].reason == "before_end_of_support")
    local boundary = release.match_rules("1.28.3", rules, { scheme = "nginx-oss", evaluated_at = "2026-04-14T12:00:00Z", release_published_date = "2026-03-24" })
    assert(boundary.results[1].outcome == "unknown" and boundary.results[1].reason == "on_end_of_support_boundary")
    local after = release.match_rules("1.28.3", rules, { scheme = "nginx-oss", evaluated_at = "2026-04-15T00:00:01Z", release_published_date = "2026-03-24" })
    assert(after.results[1].outcome == "matched" and after.results[1].reason == "past_end_of_support")
    return { data = { branch_class = after.release.branch_class, matched = after.matched_count } }
  end,
}`
	out3, err := r.Execute(context.Background(), task(scribe.Sirius, nginxSource))
	if err != nil {
		t.Fatalf("nginx lifecycle Lua test failed: %v", err)
	}
	d3 := out3.Data.(map[string]any)
	if d3["branch_class"] != "stable" || d3["matched"] != int64(1) {
		t.Fatalf("unexpected nginx Lua data: %+v", d3)
	}
}

func BenchmarkLuaReleaseMatchRules(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("local RULES = {\n")
	for i := 0; i < 21; i++ {
		fmt.Fprintf(&sb, "  { id = \"CVE-2026-%05d\", branch = \"2.4\", ranges = { { min = \"2.4.0\", max = \"2.4.%d\", max_exclusive = true } } },\n", 10000+i, 50+(i%25))
	}
	sb.WriteString("}\nreturn { api_version = 1, action = function()\n")
	sb.WriteString("  local res = release.match_rules(\"2.4.49\", RULES, { scheme = \"apache-httpd\", platform = \"unix\" })\n")
	sb.WriteString("  return { verdict = \"unknown\", data = { matched = res.matched_count, in_range = res.in_range_count } }\n")
	sb.WriteString("end }\n")

	r, err := NewNative(Options{})
	if err != nil {
		b.Fatal(err)
	}
	t := task(scribe.Sirius, sb.String())
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		out, err := r.Execute(ctx, t)
		if err != nil {
			b.Fatal(err)
		}
		if out.Data.(map[string]any)["matched"] != int64(21) {
			b.Fatalf("unexpected result: %+v", out.Data)
		}
	}
}
