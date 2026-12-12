// SPDX-License-Identifier: Apache-2.0

package stringlib

import (
	"github.com/SiriusScan/scribe/internal/thirdparty/golua/lib/stringlib/pattern"
	rt "github.com/SiriusScan/scribe/internal/thirdparty/golua/runtime"
)

// A runtime reuses at most maxCachedPatterns successfully compiled patterns of
// at most maxCachedPatternBytes bytes each. Longer, invalid and further
// patterns are compiled on every call, as before. Compiled patterns are
// immutable: matchers copy the Pattern header and only read its items.
const (
	maxCachedPatterns     = 64
	maxCachedPatternBytes = 256
)

type patternCacheKey struct{}

type patternCache map[string]*pattern.Pattern

// compilePattern returns the compiled form of ptn. The cache belongs to t's
// runtime, so nothing is shared between executions, and the memory each entry
// retains is charged to that runtime when the entry is added.
func compilePattern(t *rt.Thread, ptn string) (*pattern.Pattern, error) {
	if len(ptn) > maxCachedPatternBytes {
		return pattern.New(ptn)
	}
	cache, _ := t.Runtime.LibState(patternCacheKey{}).(patternCache)
	if pat, ok := cache[ptn]; ok {
		return pat, nil
	}
	pat, err := pattern.New(ptn)
	if err != nil || len(cache) >= maxCachedPatterns {
		return pat, err
	}
	t.RequireBytes(len(ptn) + pat.RetainedBytes())
	if cache == nil {
		cache = make(patternCache, 8)
		t.Runtime.SetLibState(patternCacheKey{}, cache)
	}
	cache[ptn] = pat
	return pat, nil
}
