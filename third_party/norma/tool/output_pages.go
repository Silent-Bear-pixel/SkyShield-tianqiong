package tool

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

const ReadToolOutputName = "ReadToolOutput"

// OutputStore owns immutable snapshots and durable delivery coverage. The host
// already serializes a conversation across processes. Striped locks also cover
// multiple sessions/continuations in this process without an unbounded lock map.
type OutputStore struct{ dir string }

var outputLocks [64]sync.Mutex

func NewOutputStore(dir string) *OutputStore { return &OutputStore{dir: dir} }

func (s *OutputStore) lock() func() {
	h := fnv.New32a()
	_, _ = h.Write([]byte(filepath.Clean(s.dir)))
	mu := &outputLocks[h.Sum32()%uint32(len(outputLocks))]
	mu.Lock()
	return mu.Unlock
}

type OutputRange struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"` // exclusive UTF-8 byte offset
}

type outputSnapshot struct {
	ID       string          `json:"id"`
	Source   string          `json:"sourceTool"`
	CallID   string          `json:"toolUseId"`
	Size     int64           `json:"totalBytes"`
	Modified int64           `json:"modified"`
	Format   string          `json:"sourceFormat"`
	Returned []OutputRange   `json:"returned"`
	Preview  json.RawMessage `json:"preview,omitempty"`
}

type OutputPageRequest struct {
	OutputID string `json:"outputId"`
	AfterID  string `json:"afterId,omitempty"`
	Offset   int64  `json:"offset"`
	MaxBytes int    `json:"maxBytes,omitempty"`
}

type OutputCoverage struct {
	ReturnedBytes    int64         `json:"returnedBytes"`
	UnreadBytes      int64         `json:"unreadBytes"`
	UnreadRanges     []OutputRange `json:"unreadRanges"`
	UnreadRangeCount int           `json:"unreadRangeCount"`
	InputComplete    bool          `json:"inputComplete"`
	Analysis         string        `json:"analysis"`
}

type OutputPage struct {
	Kind         string          `json:"kind"`
	OutputID     string          `json:"outputId"`
	Source       string          `json:"sourceTool"`
	SourceFormat string          `json:"sourceFormat"`
	TotalBytes   int64           `json:"totalBytes"`
	Offset       int64           `json:"offset"`
	EndOffset    int64           `json:"endOffset"`
	NextOffset   *int64          `json:"nextOffset,omitempty"`
	HasMore      bool            `json:"hasMore"`
	Content      string          `json:"content"`
	Preview      json.RawMessage `json:"preview,omitempty"`
	Coverage     OutputCoverage  `json:"coverage"`
	Notice       string          `json:"notice"`
}

func outputID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		panic(err) // cryptographic randomness failure is not recoverable
	}
	return hex.EncodeToString(id[:])
}

func validOutputID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}

func (s *OutputStore) open(create bool) (*os.Root, error) {
	if s == nil || s.dir == "" {
		return nil, errors.New("tool output storage is unavailable")
	}
	// The host owns/creates the session directory. Never recreate deleted
	// workspaces from a late tool completion after cancellation or deletion.
	parent, err := os.OpenRoot(filepath.Dir(s.dir))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	base := filepath.Base(s.dir)
	if create {
		if err := parent.Mkdir(base, 0700); err != nil && !os.IsExist(err) {
			return nil, err
		}
	}
	// Resolve beneath the session directory, so a workspace-created symlink
	// cannot redirect the output store into another user's workspace.
	return parent.OpenRoot(base)
}

func saveSnapshot(root *os.Root, meta outputSnapshot) error {
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	name := meta.ID + "-" + outputID() + ".tmp"
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(name)
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return root.Rename(name, meta.ID+".meta.json")
}

func loadSnapshot(root *os.Root, id string) (outputSnapshot, error) {
	var meta outputSnapshot
	if !validOutputID(id) {
		return meta, errors.New("invalid outputId")
	}
	f, err := root.Open(id + ".meta.json")
	if err != nil {
		return meta, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(b) > 1<<20 {
		return meta, errors.New("output snapshot metadata is unreadable or too large")
	}
	if err := json.Unmarshal(b, &meta); err != nil || meta.ID != id || meta.Size < 0 {
		return meta, errors.New("invalid output snapshot metadata")
	}
	end := int64(0)
	for _, r := range meta.Returned {
		if r.Start < end || r.Start < 0 || r.End <= r.Start || r.End > meta.Size {
			return meta, errors.New("invalid output coverage ranges")
		}
		end = r.End
	}
	return meta, nil
}

// Capture keeps the exact original text. The first page and every subsequent
// page use the same snapshot; paging never re-executes the source tool.
func (s *OutputStore) Capture(raw, source, callID string, budget int) (string, error) {
	id, err := s.Save(raw, source, callID)
	if err != nil {
		return "", err
	}
	return s.Read(OutputPageRequest{OutputID: id}, budget)
}

// Save persists evidence without claiming any of its bytes were delivered.
// Confined tool workers use it to transfer references instead of huge frames.
func (s *OutputStore) Save(raw, source, callID string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errors.New("tool output is not valid UTF-8; cannot expose lossless text pages")
	}
	unlock := s.lock()
	defer unlock()
	root, err := s.open(true)
	if err != nil {
		return "", err
	}
	defer root.Close()
	meta := outputSnapshot{ID: outputID(), Source: source, CallID: callID, Size: int64(len(raw)), Format: "text"}
	if json.Valid([]byte(raw)) {
		meta.Format = "json"
		// Lifecycle metadata is only an overview; raw content remains lossless.
		if preview, ok := structuredPreview(raw, 2048, ""); ok {
			var v struct {
				Preview json.RawMessage `json:"preview"`
			}
			if json.Unmarshal([]byte(preview), &v) == nil {
				meta.Preview = v.Preview
			}
		}
	}
	f, err := root.OpenFile(meta.ID+".txt", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	_, err = io.WriteString(f, raw)
	if err == nil {
		err = f.Sync()
	}
	info, statErr := f.Stat()
	closeErr := f.Close()
	if err == nil {
		err = errors.Join(statErr, closeErr)
	}
	if err != nil {
		return "", err
	}
	meta.Modified = info.ModTime().UnixNano()
	if err := saveSnapshot(root, meta); err != nil {
		return "", err
	}
	return meta.ID, nil
}

func (s *OutputStore) Read(request OutputPageRequest, budget int) (string, error) {
	unlock := s.lock()
	defer unlock()
	root, err := s.open(false)
	if request.OutputID == "" && os.IsNotExist(err) {
		return `{"kind":"tool_output_index","items":[],"hasMore":false}`, nil
	}
	if err != nil {
		return "", err
	}
	defer root.Close()
	if request.OutputID == "" {
		return outputIndex(root, request.AfterID, budget)
	}
	meta, err := loadSnapshot(root, request.OutputID)
	if err != nil {
		return "", err
	}
	return readOutputPage(root, meta, request, budget)
}

func mergeOutputRanges(ranges []OutputRange, next OutputRange) []OutputRange {
	all := append(append([]OutputRange(nil), ranges...), next)
	sort.Slice(all, func(i, j int) bool { return all[i].Start < all[j].Start })
	out := make([]OutputRange, 0, len(all))
	for _, r := range all {
		if r.End <= r.Start {
			continue
		}
		if len(out) > 0 && r.Start <= out[len(out)-1].End {
			out[len(out)-1].End = max(out[len(out)-1].End, r.End)
		} else {
			out = append(out, r)
		}
	}
	return out
}

func outputCoverage(meta outputSnapshot, returned []OutputRange) OutputCoverage {
	c := OutputCoverage{UnreadRanges: []OutputRange{}, Analysis: "not_verified"}
	pos := int64(0)
	for _, r := range returned {
		if r.Start > pos {
			c.UnreadRanges = append(c.UnreadRanges, OutputRange{pos, r.Start})
		}
		c.ReturnedBytes += r.End - r.Start
		pos = r.End
	}
	if pos < meta.Size {
		c.UnreadRanges = append(c.UnreadRanges, OutputRange{pos, meta.Size})
	}
	c.UnreadBytes = meta.Size - c.ReturnedBytes
	c.InputComplete = c.UnreadBytes == 0
	c.UnreadRangeCount = len(c.UnreadRanges)
	c.UnreadRanges = c.UnreadRanges[:min(4, len(c.UnreadRanges))]
	return c
}

func readOutputPage(root *os.Root, meta outputSnapshot, req OutputPageRequest, budget int) (string, error) {
	if req.Offset < 0 || req.Offset > meta.Size || req.MaxBytes < 0 {
		return "", errors.New("invalid page offset or maxBytes")
	}
	info, err := root.Lstat(meta.ID + ".txt")
	if err != nil || !info.Mode().IsRegular() || info.Size() != meta.Size || info.ModTime().UnixNano() != meta.Modified {
		return "", errors.New("output snapshot missing or changed; coverage cannot be advanced")
	}
	f, err := root.Open(meta.ID + ".txt")
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return "", errors.New("output snapshot changed while opening")
	}
	limit := min(max(budget, 0), int(meta.Size-req.Offset))
	if req.MaxBytes > 0 {
		limit = min(limit, req.MaxBytes)
	}
	data := make([]byte, limit)
	n, readErr := f.ReadAt(data, req.Offset)
	if readErr != nil && readErr != io.EOF {
		return "", readErr
	}
	data = data[:n]
	if len(data) > 0 && !utf8.RuneStart(data[0]) {
		return "", errors.New("offset splits UTF-8; use the returned nextOffset")
	}
	for pos := 0; pos < len(data); {
		r, size := utf8.DecodeRune(data[pos:])
		if r == utf8.RuneError && size == 1 {
			if !utf8.FullRune(data[pos:]) && req.Offset+int64(len(data)) < meta.Size {
				data = data[:pos]
				break
			}
			return "", errors.New("output contains non-UTF-8 data; cannot return lossless text pages")
		}
		pos += size
	}
	if len(data) == 0 && req.Offset < meta.Size {
		return "", errors.New("page allowance cannot hold one UTF-8 character; increase maxBytes or free context")
	}
	if after, err := f.Stat(); err != nil || after.Size() != meta.Size || after.ModTime().UnixNano() != meta.Modified {
		return "", errors.New("output snapshot changed while reading")
	}
	p := OutputPage{Kind: "tool_output_page", OutputID: meta.ID, Source: meta.Source,
		SourceFormat: meta.Format, TotalBytes: meta.Size, Offset: req.Offset, Preview: meta.Preview,
		Notice: "Content is a lossless UTF-8 byte slice, possibly a JSON fragment. ReadToolOutput(outputId, offset=nextOffset) continues this snapshot. unreadRanges have not been returned; do not claim they were analyzed. Returned does not prove analyzed."}
	// Fit the serialized envelope, including escaping and coverage, not merely
	// the raw content. This matters for multiline, CJK and escaped JSON strings.
	text := string(data)
	encode := func(size int) ([]byte, []OutputRange) {
		p.Content = outputHead(text, size)
		p.EndOffset = req.Offset + int64(len(p.Content))
		p.HasMore, p.NextOffset = p.EndOffset < meta.Size, nil
		if p.HasMore {
			next := p.EndOffset
			p.NextOffset = &next
		}
		ranges := mergeOutputRanges(meta.Returned, OutputRange{req.Offset, p.EndOffset})
		p.Coverage = outputCoverage(meta, ranges)
		b, _ := json.Marshal(p)
		return b, ranges
	}
	minimal, _ := encode(0)
	if len(minimal)+8 > budget {
		p.Notice = "Unread ranges are not analyzed. Continue with ReadToolOutput using nextOffset; inputComplete only means all bytes were returned."
		minimal, _ = encode(0)
	}
	if len(minimal)+8 > budget {
		p.Preview = nil
		minimal, _ = encode(0)
	}
	if len(minimal) > budget {
		return "", fmt.Errorf("page metadata needs %d bytes; remaining context budget is %d", len(minimal), budget)
	}
	low, high := 0, len(data)
	for low < high {
		mid := low + (high-low+1)/2
		b, _ := encode(mid)
		if len(b) <= budget {
			low = mid
		} else {
			high = mid - 1
		}
	}
	b, ranges := encode(low)
	meta.Returned = ranges
	if err := saveSnapshot(root, meta); err != nil {
		return "", fmt.Errorf("cannot persist output coverage: %w", err)
	}
	return string(b), nil
}

func (s *OutputStore) Tool() CoreTool {
	return Build(Spec{Name: ReadToolOutputName,
		Description: "Read a saved tool result without rerunning it. Use outputId and offset=nextOffset. Omit outputId to list snapshots; continue that index with afterId=nextAfterId. Data pages are contiguous UTF-8 byte slices; JSON may span pages. Coverage tracks unread bytes, never certifies analysis. Omit maxBytes to use remaining context.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"outputId": map[string]any{"type": "string"}, "offset": map[string]any{"type": "integer", "minimum": 0},
			"afterId":  map[string]any{"type": "string"},
			"maxBytes": map[string]any{"type": "integer", "minimum": 1}}, "additionalProperties": false},
		ReadOnly: always, Concurrent: always, Permissions: allowReadOnly,
		Run: func(_ context.Context, raw json.RawMessage, tc *ToolContext) (Result, error) {
			var req OutputPageRequest
			if json.Unmarshal(raw, &req) != nil || req.OutputID != "" && !validOutputID(req.OutputID) || req.AfterID != "" && !validOutputID(req.AfterID) || req.Offset < 0 || req.MaxBytes < 0 {
				return Errorf("invalid tool output page request"), nil
			}
			if tc != nil && tc.DeferCapture {
				return Result{OutputPage: &req}, nil
			}
			page, err := s.Read(req, maxOut(tc))
			if err != nil {
				return Errorf(err.Error()), nil
			}
			return Text(page), nil
		}})
}
