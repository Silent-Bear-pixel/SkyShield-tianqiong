package infrastructure

import (
	"encoding/json"
	"slices"
	"testing"

	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

func TestFscanCapabilitiesAreOptedIntoIndependently(t *testing.T) {
	cases := []struct {
		name, raw         string
		brute, web, redis bool
	}{
		{"default", `{}`, false, false, false},
		{"brute", `{"services":["ssh"],"bruteForce":true,"reason":"test"}`, true, false, false},
		{"web", `{"webPoc":true,"pocFilter":"spring","reason":"test"}`, false, true, false},
		{"redis", `{"redisExploit":{"writePath":"/tmp/proof.rdb","writeContent":"literal $(command) value"},"reason":"test"}`, false, false, true},
		{"combined", `{"bruteForce":true,"webPoc":true,"redisExploit":{"writePath":"/tmp/proof.rdb","writeContent":"proof"},"reason":"test"}`, true, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args, e := fscanArguments(app.Scan{Mode: "assessment", Options: json.RawMessage(c.raw)}, "targets", "results", "ports.txt")
			if e != nil {
				t.Fatal(e)
			}
			if slices.Contains(args, "-nobr") == c.brute || slices.Contains(args, "-nopoc") == c.web || slices.Contains(args, "-noredis") == c.redis {
				t.Fatalf("wrong capability selection: %v", args)
			}
			if slices.Contains(args, "-rwp") != c.redis || slices.Contains(args, "-rwc") != c.redis {
				t.Fatalf("missing Redis operation arguments: %v", args)
			}
			if c.name == "redis" && !slices.Contains(args, "literal $(command) value") {
				t.Fatal("operation payload was interpreted instead of passed literally")
			}
		})
	}
}

func TestFscanWebAndCredentialEvidence(t *testing.T) {
	raw := []byte(`{"scan_time":"2026-01-01T00:00:00Z","vulns":[{"type":"VULN","target":"http://127.0.0.1/","status":"vulnerable","details":{"vulnerability_name":"fixture Web PoC"}},{"type":"VULN","target":"127.0.0.1:6379","details":{"service":"redis","type":"weak_credential"}}]}`)
	rows, e := parseFscan(raw, []string{"127.0.0.1"}, []int{80, 6379}, true)
	if e != nil || len(rows) != 2 || rows[0].Port != 80 {
		t.Fatalf("web evidence lost: %v %v", rows, e)
	}
	var detail map[string]any
	if e := json.Unmarshal(rows[1].Details, &detail); e != nil {
		t.Fatal(e)
	}
	if detail["vulnerability"] != "redis 弱口令" || detail["severity"] != "high" {
		t.Fatalf("weak credential evidence not classified: %v", detail)
	}
	if validatePOCFilter("Spring,gitlab", []string{"poc-yaml-spring-test", "poc-yaml-gitlab-test"}) != nil {
		t.Fatal("valid PoC filter rejected")
	}
	if validatePOCFilter("missing", []string{"poc-yaml-spring-test"}) == nil {
		t.Fatal("missing PoC silently accepted")
	}
}
