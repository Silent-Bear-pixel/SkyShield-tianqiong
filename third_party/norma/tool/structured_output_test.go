package tool

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCapturePreservesStructuredStatusAndFullOutput(t *testing.T) {
	for _, nested := range []bool{false, true} {
		t.Run(map[bool]string{false: "scan", true: "mcp_result"}[nested], func(t *testing.T) {
			// Status and error are deliberately after the payload, reproducing the
			// scan response which used to lose its tail at the global capture point.
			raw := `{"targets":[` + strings.Repeat(`"192.168.100.100",`, 4095) + `"192.168.100.101"],"status":"partial","phase":"saving","id":9007199254740993,"error":"scan timed out","observationCount":982}`
			if nested {
				raw = `{"data":` + raw + `,"success":false}`
			}
			dir := t.TempDir()
			tc := &ToolContext{WorkingDir: dir, OutputDir: dir}
			got := CaptureOnce(tc, raw)
			var envelope struct {
				Kind           string          `json:"kind"`
				Truncated      bool            `json:"truncated"`
				FullOutputFile string          `json:"fullOutputFile"`
				Preview        json.RawMessage `json:"preview"`
			}
			if err := json.Unmarshal([]byte(got), &envelope); err != nil || !envelope.Truncated || envelope.Kind != "tool_output_preview" || len(got) > 8192 {
				t.Fatalf("invalid bounded JSON preview (%d bytes): %v", len(got), err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(envelope.Preview, &fields); err != nil {
				t.Fatal(err)
			}
			if nested {
				if string(fields["success"]) != "false" {
					t.Fatal("failure flag lost")
				}
				if err := json.Unmarshal(fields["data"], &fields); err != nil {
					t.Fatal(err)
				}
			}
			for key, want := range map[string]string{"status": `"partial"`, "phase": `"saving"`, "error": `"scan timed out"`, "id": "9007199254740993", "observationCount": "982"} {
				if string(fields[key]) != want {
					t.Fatalf("%s lost or changed: %s", key, fields[key])
				}
			}
			if !strings.Contains(string(fields["targets"]), `"totalItems":4096`) {
				t.Fatal("sample lost original target count")
			}
			full, err := os.ReadFile(filepath.Join(dir, envelope.FullOutputFile))
			if err != nil || string(full) != raw {
				t.Fatal("full evidence not retained", err)
			}
			if CaptureOnce(tc, got) != got {
				t.Fatal("structured output captured twice")
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 1 {
				t.Fatal("duplicate artifact", err)
			}
		})
	}
}

func TestCaptureStructuredOutputWithoutWritableArtifact(t *testing.T) {
	raw := `{"diagnostic":"` + strings.Repeat(`\u003c异常🙂\n`, 10000) + `deadline exceeded","status":"failed","hasMore":false}`
	for _, budget := range []int{512, 1024, 8192, 30000} {
		tc := &ToolContext{MaxOutputChars: budget, OutputDir: "/dev/null/unwritable"}
		got := CaptureOnce(tc, raw)
		if len(got) > budget || !utf8.ValidString(got) || !json.Valid([]byte(got)) || !strings.Contains(got, `"status":"failed"`) || !strings.Contains(got, `"hasMore":false`) || !strings.Contains(got, "deadline exceeded") {
			t.Fatalf("failure metadata lost at budget %d: %s", budget, got)
		}
		if strings.Contains(got, `"fullOutputFile"`) {
			t.Fatal("advertised an artifact which was not saved")
		}
		if CaptureOnce(tc, got) != got {
			t.Fatal("preview without artifact is not idempotent")
		}
	}
}

func TestCapturePlainLogKeepsFinalStatusAndValidUTF8(t *testing.T) {
	raw := "scan started\n" + strings.Repeat("发现主机🙂\n", 10000) + "\nscan finished: partial, deadline exceeded"
	got := CaptureOnce(&ToolContext{OutputDir: t.TempDir(), MaxOutputChars: 512}, raw)
	if !strings.HasPrefix(got, "scan started") || !strings.HasSuffix(got, "scan finished: partial, deadline exceeded") || !utf8.ValidString(got) || !strings.Contains(got, "<persisted-output>") {
		t.Fatal("plain scan output lost its final status or split UTF-8", got)
	}
}

func TestCaptureDoesNotTrustOversizedPreviewMarker(t *testing.T) {
	raw := `{"kind":"tool_output_preview","truncated":true,"payload":"` + strings.Repeat("x", 60000) + `","status":"failed"}`
	got := CaptureOnce(nil, raw)
	if len(got) > 8192 || !json.Valid([]byte(got)) || !strings.Contains(got, `"status":"failed"`) {
		t.Fatal("oversized tool output bypassed capture using a preview marker")
	}
}

func TestCapturePrioritizesStatusInWideObjects(t *testing.T) {
	value := map[string]any{
		"status": "failed", "phase": "saving", "hasMore": false,
		"observationCount": 982, "error": "scanner exited",
		strings.Repeat("key", 20000): "unbounded dynamic key",
	}
	for i := range 100 {
		value[fmt.Sprintf("aaa_payload_%03d", i)] = strings.Repeat("log entry", 2000)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	got := CaptureOnce(nil, string(raw))
	if len(got) > defaultMaxOutput || !json.Valid([]byte(got)) || !strings.Contains(got, `"status":"failed"`) || !strings.Contains(got, `"observationCount":982`) || !strings.Contains(got, `"omittedFields":`) {
		t.Fatal("wide object lost lifecycle metadata", got)
	}
}
