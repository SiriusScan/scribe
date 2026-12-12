// Copyright (c) 2026 Sirius Scan.
// Licensed under the Apache License, Version 2.0; see ../../LICENSE.
package stringlib

import (
	"io"
	"strings"
	"testing"

	rt "github.com/SiriusScan/scribe/internal/thirdparty/golua/runtime"
)

func runStringMatching(t *testing.T, expr string) ([]rt.Value, error) {
	t.Helper()
	r := rt.New(io.Discard)
	defer r.Close(nil)
	pkg, _ := load(r)
	r.SetEnv(r.GlobalEnv(), "string", pkg)
	chunk, err := r.CompileAndLoadLuaChunk(t.Name(), []byte("return "+expr), rt.TableValue(r.GlobalEnv()))
	if err != nil {
		t.Fatalf("compile %s: %v", expr, err)
	}
	result := rt.NewTerminationWith(nil, 0, true)
	err = rt.Call(r.MainThread(), rt.FunctionValue(chunk), nil, result)
	return result.Etc(), err
}

func checkStringMatching(t *testing.T, expr string, want ...rt.Value) {
	t.Helper()
	got, err := runStringMatching(t, expr)
	if err != nil {
		t.Fatalf("%s: %v", expr, err)
	}
	if len(got) != len(want) {
		t.Fatalf("%s returned %d values, want %d", expr, len(got), len(want))
	}
	for i := range want {
		if !got[i].Equals(want[i]) {
			t.Errorf("%s result %d = %#v, want %#v", expr, i+1, got[i].Interface(), want[i].Interface())
		}
	}
}

func TestStringFindLua54(t *testing.T) {
	for _, test := range []struct {
		name, expr string
		start, end int64
	}{
		{"empty pattern at start", `("abc"):find("", 1)`, 1, 0},
		{"empty pattern with offset", `("abc"):find("", 2)`, 2, 1},
		{"empty pattern at end", `("abc"):find("", 4)`, 4, 3},
		{"empty pattern past end", `("abc"):find("", 5)`, 0, 0},
		{"empty pattern with negative init", `("abc"):find("", -1)`, 3, 2},
		{"empty pattern with zero init", `("abc"):find("", 0)`, 1, 0},
		{"plain at first match", `("xx</a>yy>"):find(">", 4, true)`, 6, 6},
		{"plain past first match", `("xx</a>yy>"):find(">", 7, true)`, 9, 9},
		{"plain with negative init", `("xx</a>yy>"):find(">", -3, true)`, 9, 9},
		{"plain with nil init", `("xx</a>yy>"):find(">", nil, true)`, 6, 6},
		{"plain with pattern characters", `("ab%d+cd%d+"):find("%d+", 4, true)`, 8, 10},
		{"empty input at start", `(""):find("", 1)`, 1, 0},
		{"empty input past end", `(""):find("", 2)`, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.start == 0 {
				checkStringMatching(t, test.expr, rt.NilValue)
				return
			}
			checkStringMatching(t, test.expr, rt.IntValue(test.start), rt.IntValue(test.end))
		})
	}
	t.Run("invalid init", func(t *testing.T) {
		_, err := runStringMatching(t, `("x"):find("y", "z")`)
		if err == nil || !strings.Contains(err.Error(), "must be an integer") {
			t.Fatalf("expected integer argument error, got %v", err)
		}
	})
}

func TestStringGsubLua54(t *testing.T) {
	for _, test := range []struct {
		name, expr, result string
		count              int64
	}{
		{"strip all NULs", `("\0\0"):gsub("%z*$", "")`, "", 1},
		{"strip all NULs with limit", `("\0\0"):gsub("%z*$", "", 1)`, "", 1},
		{"strip trailing NULs", `("a\0\0"):gsub("%z*$", "")`, "a", 1},
		{"strip leading NULs", `("\0\0a"):gsub("%z*", "")`, "a", 2},
		{"strip prefix", `("abc"):gsub("a", "")`, "bc", 1},
		{"strip whole input", `("abc"):gsub(".*", "")`, "", 1},
		{"skip adjacent empty match", `("abc"):gsub("b*", "Z")`, "ZaZcZ", 3},
		{"skipped match preserves limit", `("abc"):gsub("b*", "Z", 3)`, "ZaZcZ", 3},
		{"limit to two matches", `("abc"):gsub("b*", "Z", 2)`, "ZaZc", 2},
		{"zero limit", `("abc"):gsub("b*", "Z", 0)`, "abc", 0},
		{"negative limit", `("abc"):gsub("b*", "Z", -1)`, "abc", 0},
		{"nil limit", `("abc"):gsub("b*", "Z", nil)`, "ZaZcZ", 3},
		{"empty replacement with empty matches", `("abc"):gsub("b*", "")`, "ac", 3},
		{"frontier match after skipped empty match", `("a1b"):gsub("%f[%a]a*", "X")`, "X1Xb", 2},
		{"false table value", `("z"):gsub("z", {z = false})`, "z", 1},
		{"empty table value", `("z"):gsub("z", {z = ""})`, "", 1},
		{"table keeps prefix", `("ab"):gsub(".", {a = false, b = ""})`, "a", 2},
		{"table keeps suffix", `("ab"):gsub(".", {a = "", b = false})`, "b", 2},
		{"function returns empty string", `("z"):gsub("z", function() return "" end)`, "", 1},
		{"function returns nil", `("z"):gsub("z", function() return nil end)`, "z", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkStringMatching(t, test.expr, rt.StringValue(test.result), rt.IntValue(test.count))
		})
	}
	t.Run("invalid limit", func(t *testing.T) {
		_, err := runStringMatching(t, `("x"):gsub("y", "z", "t")`)
		if err == nil || !strings.Contains(err.Error(), "must be an integer") {
			t.Fatalf("expected integer argument error, got %v", err)
		}
	})
}
