// SPDX-License-Identifier: Apache-2.0

//go:build !noquotas

package stringlib

import (
	"testing"

	rt "github.com/SiriusScan/scribe/internal/thirdparty/golua/runtime"
)

func TestPatternCacheChargesRetainedMemoryOnce(t *testing.T) {
	r := patternRuntime()
	const ptn = "authorization%s*:%s*[^;,%c]+"
	var miss, hit uint64
	_, err := r.MainThread().CallContext(rt.RuntimeContextDef{HardLimits: roomyLimits}, func() error {
		before := r.UsedResources().Memory
		pat, err := compilePattern(r.MainThread(), ptn)
		if err != nil {
			return err
		}
		miss = r.UsedResources().Memory - before
		if want := uint64(len(ptn) + pat.RetainedBytes()); miss != want {
			t.Errorf("first compile charged %d bytes, want %d", miss, want)
		}
		before = r.UsedResources().Memory
		again, err := compilePattern(r.MainThread(), ptn)
		if again != pat {
			t.Error("second compile did not reuse the cached pattern")
		}
		hit = r.UsedResources().Memory - before
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if miss == 0 || hit != 0 {
		t.Fatalf("charged miss=%d hit=%d", miss, hit)
	}
}
