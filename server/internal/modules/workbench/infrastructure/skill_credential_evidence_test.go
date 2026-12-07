package infrastructure

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestSkillReadsOverrideMaskingWithoutChangingArchivedMethodology(t *testing.T) {
	digest := SkillDigest()
	for _, path := range []string{"code-security-audit/SKILL.md", "java-security-audit/SKILL.md", "code-security-audit/templates/report-template.md", "code-security-audit/templates/finding-snippet.md"} {
		raw, err := skillFiles.ReadFile("skills/" + path)
		if err != nil {
			t.Fatal(err)
		}
		input, _ := json.Marshal(map[string]string{"path": path})
		result, err := skillTool().Call(t.Context(), input, nil)
		if err != nil || result.IsError {
			t.Fatalf("read %s: %v", path, err)
		}
		text := result.Flatten()
		if !strings.Contains(text, agent.CredentialEvidenceInstructions) || !strings.HasSuffix(text, string(raw)) {
			t.Fatalf("skill %s lost current disclosure policy or archived content", path)
		}
	}
	if SkillDigest() != digest {
		t.Fatal("reading the presentation override changed the run methodology digest")
	}
}
