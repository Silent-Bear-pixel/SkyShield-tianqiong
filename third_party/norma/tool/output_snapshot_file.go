package tool

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// captureTaskOutput runs before Manager.Forget can delete a completed command's
// output. It captures the entire fixed prefix, not Manager.Output's 30 KB tail.
// The local worker returns only an opaque snapshot ID to the host harness.
func captureTaskOutput(tc *ToolContext, info TaskInfo, source string) (Result, bool) {
	if tc == nil || !tc.DeferCapture || tc.OutputDir == "" {
		return Result{}, false
	}
	stat, err := os.Stat(info.OutputPath)
	if err != nil || stat.Size() <= defaultMaxOutput {
		return Result{}, false
	}
	preview, _ := json.Marshal(map[string]any{"taskId": info.ID, "status": info.Status, "exitCode": info.ExitCode,
		"snapshotBytes": stat.Size(), "sourceStillRunning": !info.Status.Terminal()})
	id, err := NewOutputStore(tc.OutputDir).snapshotFile(info.OutputPath, stat.Size(), source, tc.ToolUseID, preview)
	if err != nil {
		return Errorf(fmt.Sprintf("完整命令输出无法保存，不能视为已完整分析；任务 %s 的原始输出仍在 %s：%v", info.ID, info.OutputPath, err)), true
	}
	return Result{OutputPage: &OutputPageRequest{OutputID: id}, IsError: info.Status != TaskRunning && info.Status != TaskCompleted}, true
}

func (s *OutputStore) snapshotFile(path string, size int64, source, callID string, preview json.RawMessage) (string, error) {
	unlock := s.lock()
	defer unlock()
	input, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer input.Close()
	root, err := s.open(true)
	if err != nil {
		return "", err
	}
	defer root.Close()
	meta := outputSnapshot{ID: outputID(), Source: source, CallID: callID, Size: size, Format: "text", Preview: preview}
	f, err := root.OpenFile(meta.ID+".txt", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	// Limit to the observed size, even if a background task keeps appending.
	// A short copy is an error, never a silently complete snapshot.
	_, err = io.CopyN(f, input, size)
	if err == nil {
		err = f.Sync()
	}
	stat, statErr := f.Stat()
	closeErr := f.Close()
	if err != nil || statErr != nil || closeErr != nil {
		_ = root.Remove(meta.ID + ".txt")
		return "", fmt.Errorf("snapshot copy failed: copy=%v stat=%v close=%v", err, statErr, closeErr)
	}
	meta.Modified = stat.ModTime().UnixNano()
	if err := saveSnapshot(root, meta); err != nil {
		return "", err
	}
	return meta.ID, nil
}
