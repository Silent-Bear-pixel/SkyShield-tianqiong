package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/tool"
)

func TestCurrentCredentialPolicyOverridesSavedPromptsAndKeepsTaskTools(t *testing.T) {
	for _, role := range []string{"mainagent", "goals"} {
		t.Run(role, func(t *testing.T) {
			provider := &credentialFixtureProvider{reply: "fixture response", stop: "end_turn"}
			ctx := WithHostPolicy(t.Context(), HostPolicy{
				PromptTemplate: func(string) (string, bool) {
					return "历史模板要求凭证必须脱敏。仅测试 fixture.example.invalid。", true
				},
				TransformTools: func(_ context.Context, _ string, base []tool.CoreTool) []tool.CoreTool {
					found := false
					for _, item := range base {
						found = found || item.Name() == "set_constraints"
					}
					if !found {
						t.Fatal("task constraint tool was removed")
					}
					return []tool.CoreTool{}
				},
			})
			if role == "mainagent" {
				main := NewMainAgent(provider, "fixture", t.TempDir(), nil, 100000, 0)
				main.SetNonStreaming(func() bool { return true })
				if _, err := main.Chat(ctx, 17, 0, nil, (&db.DB{}).Exploration(17), "fixture goal", "显示凭证原文", nil, nil, nil, nil, nil); err != nil {
					t.Fatal(err)
				}
			} else {
				DecomposeGoalsWithProvider(ctx, provider, t.TempDir(), "fixture goal", "", nil, nil, 0, true, 0, nil)
			}
			prompt := strings.Join(provider.request.System, "\n")
			if provider.calls != 1 || !strings.Contains(prompt, CredentialEvidenceInstructions) || strings.Index(prompt, CredentialEvidenceInstructions) <= strings.Index(prompt, "历史模板要求凭证必须脱敏") {
				t.Fatal("current policy missing from the actual model request")
			}
			if !strings.Contains(prompt, "仅测试 fixture.example.invalid") {
				t.Fatal("saved task scope changed")
			}
		})
	}
}
