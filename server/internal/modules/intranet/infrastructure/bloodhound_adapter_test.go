package infrastructure

import (
	"strings"
	"testing"
)

func TestDirectoryQueryAndReturnedDomainAreBounded(t *testing.T) {
	sid := "S-1-5-21-1-2-3"
	queries, e := directoryQueries(sid)
	if e != nil || len(queries) != 2 {
		t.Fatal(e)
	}
	if _, e = directoryQueries(sid + "' RETURN n //"); e == nil {
		t.Fatal("query injection accepted")
	}
	raw := `{"success":true,"data":{"nodes":{"1":{"label":"TEST","kind":"User","objectId":"S-1-5-21-1-2-3-1001","properties":{"domainsid":"S-1-5-21-1-2-3"}}},"edges":[]}}`
	graph, e := parseDirectory([]byte(raw), sid)
	if e != nil || len(graph.Nodes) != 1 {
		t.Fatalf("graph parse: %v %v", graph, e)
	}
	if _, e = parseDirectory([]byte(strings.ReplaceAll(raw, sid, "S-1-5-21-4-5-6")), sid); e == nil {
		t.Fatal("foreign graph accepted")
	}
	if _, e = parseDirectory([]byte(`{"success":false,"data":{}}`), sid); e == nil {
		t.Fatal("query error treated as empty success")
	}
	empty, e := parseDirectory([]byte(`{"success":true,"data":{"nodes":[],"edges":[]}}`), sid)
	if e != nil || len(empty.Nodes) != 0 {
		t.Fatal("upstream no-results response must be an empty graph", e)
	}
	if _, e = parseDirectory([]byte(`{"success":true,"data":{"nodes":[{}],"edges":[]}}`), sid); e == nil {
		t.Fatal("malformed node array accepted")
	}
}
