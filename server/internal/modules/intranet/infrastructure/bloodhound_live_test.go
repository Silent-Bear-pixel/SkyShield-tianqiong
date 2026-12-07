package infrastructure

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

// This fixture only imports fabricated objects into the locally provisioned CE.
// It neither connects to AD nor runs a collector against a network.
func TestBloodhoundLocalIntegration(t *testing.T) {
	path := os.Getenv("SKYSHIELD_BLOODHOUND_TEST_CONFIG")
	if path == "" {
		t.Skip("local BloodHound integration is opt-in")
	}
	if os.Getenv("TIANQIONG_AI_TOOL_RUNNER") == "" {
		t.Fatal("MCP worker binary required")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var config airuntime.MCPConfig
	var input struct {
		Command string
		Args    []string
		Env     map[string]string
	}
	if e = json.Unmarshal(raw, &input); e != nil {
		t.Fatal(e)
	}
	config = airuntime.MCPConfig{ID: uuid.NewString(), Name: "bloodhound-fixture", Transport: "stdio", Command: input.Command, Args: input.Args, Env: input.Env}
	if config.Env["BLOODHOUND_DOMAIN"] != "127.0.0.1" {
		t.Fatal("fixture requires local BloodHound")
	}
	sid := "S-1-5-21-900000001-900000002-900000003"
	collection := map[string]any{"meta": map[string]any{"type": "users", "version": 6, "count": 2}, "data": []any{
		map[string]any{"ObjectIdentifier": sid + "-1001", "Properties": map[string]any{"name": "SKYSHIELD-FIXTURE@TEST.INVALID", "domain": "TEST.INVALID", "domainsid": sid, "distinguishedname": "CN=SkyShield Fixture,DC=test,DC=invalid", "enabled": true}, "Aces": []any{map[string]any{"PrincipalSID": sid + "-1002", "PrincipalType": "User", "RightName": "GenericAll", "IsInherited": false}}, "IsDeleted": false, "IsACLProtected": false},
		map[string]any{"ObjectIdentifier": sid + "-1002", "Properties": map[string]any{"name": "SKYSHIELD-FIXTURE-OWNER@TEST.INVALID", "domain": "TEST.INVALID", "domainsid": sid, "enabled": true}, "Aces": []any{}, "IsDeleted": false, "IsACLProtected": false},
	}}
	payload, _ := json.Marshal(collection)
	s := Scanner{Resolve: func(context.Context, int, string) ([]airuntime.MCPConfig, error) {
		return []airuntime.MCPConfig{config}, nil
	}, Connect: airuntime.NewMCPConnector(t.TempDir())}
	p := app.Project{ID: uuid.NewString(), OwnerUserID: 1, BloodhoundMCPID: config.ID, DomainSID: sid, CIDRs: json.RawMessage(`["127.0.0.1/32"]`)}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	status, e := s.BloodhoundStatus(ctx, p)
	if e != nil || !status.Ready {
		t.Fatalf("connection failed: %v %s", e, status.Message)
	}
	out, e := s.Scan(ctx, p, app.Scan{Mode: "bloodhound", InputFilename: "skyshield-fixture-users.json", InputPayload: payload}, func(phase string) { t.Log(phase) })
	if e != nil {
		t.Fatal(e)
	}
	if out.Graph == nil || len(out.Graph.Nodes) != 2 || len(out.Graph.Edges) != 1 {
		t.Fatal("imported fixture missing from MCP graph")
	}
	found := false
	for _, n := range out.Graph.Nodes {
		found = found || (n.Label == "SKYSHIELD-FIXTURE@TEST.INVALID" && n.Details["enabled"] == true)
	}
	if !found {
		t.Fatal("fixture node not returned")
	}
	// A second project bound to another SID must not see the first graph's data.
	p.DomainSID = "S-1-5-21-900000004-900000005-900000006"
	out, e = s.Scan(ctx, p, app.Scan{Mode: "bloodhound"}, func(string) {})
	if e != nil {
		t.Fatal(e)
	}
	if len(out.Graph.Nodes) != 0 {
		t.Fatal("foreign domain data visible")
	}
}
