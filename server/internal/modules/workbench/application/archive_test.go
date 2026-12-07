package application

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"strings"
	"testing"
)

func testZIP(t *testing.T, names []string, contents []string, mode fs.FileMode) []byte {
	t.Helper()
	var buffer bytes.Buffer
	w := zip.NewWriter(&buffer)
	for i, name := range names {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetMode(mode)
		f, e := w.CreateHeader(h)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write([]byte(contents[i])); e != nil {
			t.Fatal(e)
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	return buffer.Bytes()
}
func TestArchiveRejectsUnsafeOrAmbiguousSources(t *testing.T) {
	for _, path := range []string{"../escape", "/absolute", "a/../b", "a\\b", "C:/x", "a\x00b", "a\nb"} {
		t.Run(path, func(t *testing.T) {
			if _, _, e := ParseArchive(testZIP(t, []string{path}, []string{"x"}, 0600)); e == nil {
				t.Fatal("unsafe path accepted")
			}
		})
	}
	for name, raw := range map[string][]byte{
		"duplicate": testZIP(t, []string{"a.go", "a.go"}, []string{"x", "y"}, 0600),
		"symlink":   testZIP(t, []string{"a.go"}, []string{"/etc/passwd"}, fs.ModeSymlink|0777),
		"bomb":      testZIP(t, []string{"a.go"}, []string{strings.Repeat("a", MaxFileBytes+1)}, 0600),
		"invalid":   []byte("not a ZIP"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, e := ParseArchive(raw); e == nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
}
func TestArchivePreservesBytesAndBinaryCoverage(t *testing.T) {
	raw := testZIP(t, []string{"z.bin", "src/main.go"}, []string{"\x00\xff", "package main\r\n"}, 0600)
	files, digest, err := ParseArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Path != "src/main.go" || string(files[0].Content) != "package main\r\n" || !files[0].Text || files[1].Text || digest != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatalf("incorrect revision: %+v", files)
	}
}
func TestEvidenceValidatesLocationsAndStableIdentity(t *testing.T) {
	file := SourceFile{Path: "src/auth.go", Text: true, SHA256: strings.Repeat("a", 64), Content: []byte("input\nquery(input)\n")}
	input := CodeFindingInput{Name: "SQL 注入", VulnClass: "SQLI", Severity: "high", Summary: "输入未经参数化", Path: file.Path, StartLine: 2, EndLine: 2, Track: "DATAFLOW", Symbol: "Lookup", EntryPoint: "GET /users", Trace: "请求参数传至 SQL 查询", Recommendation: "参数化查询", Verification: "source_only"}
	e, err := PrepareEvidence("r1", file, input)
	if err != nil {
		t.Fatal(err)
	}
	if e.Snippet != "query(input)" {
		t.Fatal(e.Snippet)
	}
	file.Content = []byte("comment\ninput\nquery(input)\n")
	input.StartLine = 3
	input.EndLine = 3
	input.Severity = "critical"
	e2, err := PrepareEvidence("r2", file, input)
	if err != nil || e2.Fingerprint != e.Fingerprint {
		t.Fatal("line movement/version/severity changed stable identity", err)
	}
	input.EntryPoint = "POST /admin"
	e3, _ := PrepareEvidence("r2", file, input)
	if e3.Fingerprint == e.Fingerprint {
		t.Fatal("distinct entry contexts merged")
	}
	input.EndLine = 100
	if _, err := PrepareEvidence("r2", file, input); err == nil {
		t.Fatal("fabricated location accepted")
	}
	input.EndLine = 3
	input.Verification = "runtime_verified"
	if _, err := PrepareEvidence("r2", file, input); err == nil {
		t.Fatal("runtime claim accepted")
	}
}
