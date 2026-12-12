package lua54

import (
	"context"
	"reflect"
	"testing"

	"github.com/SiriusScan/scribe"
)

func TestStringFindAndGsubLua54Regressions(t *testing.T) {
	runtime := native(t, Options{})
	output, err := runtime.Execute(context.Background(), task(scribe.Sirius, `
return {api_version = 1, action = function()
  local data = {}
  local function check(name, wantFirst, wantSecond, first, second)
    assert(first == wantFirst and second == wantSecond, name)
    data[name] = {first, second}
  end
  check("find_empty_at_end", 4, 3, ("abc"):find("", 4))
  check("find_plain_offset", 6, 6, ("xx</a>yy>"):find(">", 4, true))
  check("gsub_strip_nuls", "", 1, ("\0\0"):gsub("%z*$", ""))
  check("gsub_strip_prefix", "bc", 1, ("abc"):gsub("a", ""))
  check("gsub_skip_empty", "ZaZcZ", 3, ("abc"):gsub("b*", "Z"))
  check("gsub_skip_empty_with_limit", "ZaZcZ", 3, ("abc"):gsub("b*", "Z", 3))
  check("gsub_negative_limit", "abc", 0, ("abc"):gsub("b*", "Z", -1))
  check("gsub_empty_table_value", "", 1, ("z"):gsub("z", {z = ""}))
  check("gsub_empty_function_result", "", 1, ("z"):gsub("z", function() return "" end))
  return {verdict = "unknown", data = data}
end}
`))
	if err != nil {
		t.Fatal(err)
	}
	if output.Verdict != scribe.Unknown {
		t.Errorf("verdict = %q, want %q", output.Verdict, scribe.Unknown)
	}
	want := map[string]any{
		"find_empty_at_end":          []any{int64(4), int64(3)},
		"find_plain_offset":          []any{int64(6), int64(6)},
		"gsub_strip_nuls":            []any{"", int64(1)},
		"gsub_strip_prefix":          []any{"bc", int64(1)},
		"gsub_skip_empty":            []any{"ZaZcZ", int64(3)},
		"gsub_skip_empty_with_limit": []any{"ZaZcZ", int64(3)},
		"gsub_negative_limit":        []any{"abc", int64(0)},
		"gsub_empty_table_value":     []any{"", int64(1)},
		"gsub_empty_function_result": []any{"", int64(1)},
	}
	if !reflect.DeepEqual(output.Data, want) {
		t.Errorf("data = %#v, want %#v", output.Data, want)
	}
}
