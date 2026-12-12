// SPDX-License-Identifier: Apache-2.0

package stringlib

import (
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/SiriusScan/scribe/internal/thirdparty/golua/lib/base"
	rt "github.com/SiriusScan/scribe/internal/thirdparty/golua/runtime"
)

func patternRuntime() *rt.Runtime {
	r := rt.New(io.Discard)
	base.Load(r)
	pkg, _ := load(r)
	r.SetEnv(r.GlobalEnv(), "string", pkg)
	return r
}

func runPatternLua(t *testing.T, r *rt.Runtime, limits rt.RuntimeResources, source string) (rt.Value, error) {
	t.Helper()
	var result rt.Value
	_, err := r.MainThread().CallContext(rt.RuntimeContextDef{HardLimits: limits}, func() error {
		chunk, err := r.CompileAndLoadLuaChunk("fixture", []byte(source), rt.TableValue(r.GlobalEnv()))
		if err != nil {
			return err
		}
		result, err = rt.Call1(r.MainThread(), rt.FunctionValue(chunk), rt.NilValue)
		return err
	})
	return result, err
}

func cachedPatterns(r *rt.Runtime) patternCache {
	cache, _ := r.LibState(patternCacheKey{}).(patternCache)
	return cache
}

var roomyLimits = rt.RuntimeResources{Cpu: 10_000_000, Memory: 32 << 20}

func TestPatternCacheIsBoundedAndSkipsLongAndInvalidPatterns(t *testing.T) {
	r := patternRuntime()
	long := strings.Repeat("a", maxCachedPatternBytes+1)
	got, err := runPatternLua(t, r, roomyLimits, `
local hits = 0
for i = 1, 200 do
  if string.find("value-" .. i, "^value%-" .. i .. "$") then hits = hits + 1 end
end
local long = string.rep("a", `+strconv.Itoa(maxCachedPatternBytes+1)+`)
if string.find(long, long) then hits = hits + 1 end
local errs = {}
for i = 1, 2 do errs[i] = select(2, pcall(string.find, "x", "%")) end
local first, second = errs[1], errs[2]
if first ~= second or not tostring(first):find("malformed pattern", 1, true) then error("invalid pattern error changed: " .. tostring(first) .. " / " .. tostring(second)) end
return hits`)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := got.TryInt(); n != 201 {
		t.Fatalf("matched %v patterns, want 201", got)
	}
	cache := cachedPatterns(r)
	if len(cache) != maxCachedPatterns {
		t.Fatalf("cache holds %d patterns, want %d", len(cache), maxCachedPatterns)
	}
	if _, ok := cache[long]; ok {
		t.Fatal("cached a pattern longer than the per-entry bound")
	}
	if _, ok := cache["%"]; ok {
		t.Fatal("cached an invalid pattern")
	}
}

func TestPatternCacheIsOwnedByOneRuntime(t *testing.T) {
	first, second := patternRuntime(), patternRuntime()
	if _, err := runPatternLua(t, first, roomyLimits, `return string.find("abc", "b+")`); err != nil {
		t.Fatal(err)
	}
	if len(cachedPatterns(first)) != 1 || cachedPatterns(second) != nil {
		t.Fatalf("cache leaked between runtimes: first=%d second=%d", len(cachedPatterns(first)), len(cachedPatterns(second)))
	}
}

func TestCachedPatternKeepsCapturesIndependent(t *testing.T) {
	r := patternRuntime()
	got, err := runPatternLua(t, r, roomyLimits, `
local p = "(%a+)=(%d+)"
local a = string.gmatch("x=1 y=2", p)
local b = string.gmatch("m=7 n=8", p)
local out = {}
for _ = 1, 2 do
  local k1, v1 = a()
  local k2, v2 = b()
  out[#out + 1] = k1 .. v1 .. k2 .. v2
end
local s, e, k, v = string.find("..q=9", p)
out[#out + 1] = s .. e .. k .. v
out[#out + 1] = (string.gsub("a=1 b=2", p, "%2%1"))
out[#out + 1] = string.match("z=5", p)
local s2, e2, pos = string.find("abc", "b()")
out[#out + 1] = s2 .. e2 .. pos
return out[1] .. "|" .. out[2] .. "|" .. out[3] .. "|" .. out[4] .. "|" .. out[5] .. "|" .. out[6]`)
	if err != nil {
		t.Fatal(err)
	}
	if want := "x1m7|y2n8|35q9|1a 2b|z|223"; got.AsString() != want {
		t.Fatalf("got %q, want %q", got.AsString(), want)
	}
}
