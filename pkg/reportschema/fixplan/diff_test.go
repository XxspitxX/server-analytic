package fixplan

import (
	"reflect"
	"testing"

	rs "server-analytic/pkg/reportschema"
)

func fx(id string, total int) rs.Fix {
	return rs.Fix{ID: id, Title: "t-" + id, Counts: rs.FixCounts{Total: total}}
}

func TestDiff(t *testing.T) {
	prev := []rs.Fix{fx("FIX-AAAAAA", 41), fx("FIX-BBBBBB", 2), fx("FIX-CCCCCC", 5)}
	cur := []rs.Fix{fx("FIX-BBBBBB", 2), fx("FIX-DDDDDD", 1)}
	r := Diff(prev, cur)
	want := []rs.FixRecapItem{{ID: "FIX-AAAAAA", Title: "t-FIX-AAAAAA", Findings: 41}, {ID: "FIX-CCCCCC", Title: "t-FIX-CCCCCC", Findings: 5}}
	if !reflect.DeepEqual(r.Resolved, want) {
		t.Fatalf("resolved = %+v", r.Resolved)
	}
	if !reflect.DeepEqual(r.Pending, []string{"FIX-BBBBBB"}) || !reflect.DeepEqual(r.New, []string{"FIX-DDDDDD"}) {
		t.Fatalf("pending = %v new = %v", r.Pending, r.New)
	}
	if e := Diff(nil, nil); e.Resolved == nil || e.Pending == nil || e.New == nil {
		t.Fatal("las listas vacías deben ser [] (no null)")
	}
}
