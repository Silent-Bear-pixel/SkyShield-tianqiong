package application

import (
	"fmt"
	"strings"
	"testing"
)

func TestSourcePageContinuesLargeRequestedRange(t *testing.T) {
	lines := make([]string, 500)
	for i := range lines {
		lines[i] = fmt.Sprintf("line %d", i+1)
	}
	file := SourceFile{Path: "pom.xml", Text: true, Content: []byte(strings.Join(lines, "\n"))}
	first, err := ReadSourcePage(file, 180, 420)
	if err != nil || first.StartLine != 180 || first.EndLine != 379 || !first.HasMore || first.NextStartLine != 380 || first.TotalLines != 500 || first.EOF {
		t.Fatalf("first page: %+v %v", first, err)
	}
	second, err := ReadSourcePage(file, first.NextStartLine, first.RequestedEndLine)
	if err != nil || second.StartLine != 380 || second.EndLine != 420 || second.HasMore || second.NextStartLine != 0 {
		t.Fatalf("continuation: %+v %v", second, err)
	}
	if first.Content+"\n"+second.Content != strings.Join(lines[179:420], "\n") {
		t.Fatal("source continuation skipped or duplicated lines")
	}
	// Clamp to EOF before the line limit and safely handle enormous endLine.
	tail, err := ReadSourcePage(file, 450, int(^uint(0)>>1))
	if err != nil || tail.EndLine != 500 || !tail.EOF || tail.HasMore || tail.Content != strings.Join(lines[449:], "\n") {
		t.Fatalf("EOF: %+v %v", tail, err)
	}
}

func TestSourcePagePreservesWholeUTF8LinesWithinByteBudget(t *testing.T) {
	line := strings.Repeat("字", 12000)
	file := SourceFile{Text: true, Content: []byte(line + "\n" + line + "\nlast")}
	first, err := ReadSourcePage(file, 1, 3)
	if err != nil || first.EndLine != 1 || first.NextStartLine != 2 || first.Content != line {
		t.Fatalf("byte page: end=%d next=%d %v", first.EndLine, first.NextStartLine, err)
	}
	second, err := ReadSourcePage(file, 2, 3)
	if err != nil || second.Content != line+"\nlast" || second.HasMore {
		t.Fatalf("byte continuation: %v", err)
	}
	file.Content = []byte(strings.Repeat("x", 64<<10) + "\nnext")
	first, err = ReadSourcePage(file, 1, 2)
	if err != nil || len(first.Content) != 64<<10 || first.EndLine != 1 || !first.HasMore {
		t.Fatal("exact byte limit failed", err)
	}
	file.Content = []byte(strings.Repeat("x", (64<<10)+1))
	if _, err := ReadSourcePage(file, 1, 1); err == nil || !strings.Contains(err.Error(), "单行超过") {
		t.Fatalf("partial line silently accepted: %v", err)
	}
}

func TestSourcePageRejectsInvalidRangesAndBinary(t *testing.T) {
	file := SourceFile{Text: true, Content: []byte("a\nb")}
	for _, span := range [][2]int{{0, 1}, {2, 1}, {3, 4}, {-1, 10}} {
		if _, err := ReadSourcePage(file, span[0], span[1]); err == nil {
			t.Fatalf("accepted invalid range %v", span)
		}
	}
	file.Text = false
	if _, err := ReadSourcePage(file, 1, 2); err == nil {
		t.Fatal("binary source accepted")
	}
}
