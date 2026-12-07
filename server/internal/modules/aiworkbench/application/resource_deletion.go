package application

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"
)

var ErrDeletionBusy = errors.New("记录所属运行仍在执行，请结束运行后再删除记录")

// Receipts contain scope identifiers, never caller-supplied filesystem paths.
type DeletionReceipt struct {
	ID             string
	Kind           string
	ResourceID     string
	TenantID       string
	OwnerUserID    int
	TaskID         int64
	ExplorationID  int64
	FirmwareRunID  string
	ReadyAfter     time.Time
	CleanupPending bool
}

type DeletionResult struct {
	ID             string `json:"id"`
	OK             bool   `json:"ok"`
	Error          string `json:"error,omitempty"`
	CleanupPending bool   `json:"cleanupPending,omitempty"`
}

type ResourceDeletionStore interface {
	DeleteResource(context.Context, int, string, string, bool) (DeletionReceipt, error)
	DeleteRecord(context.Context, int, string, int64) error
	PendingResourceDeletions(context.Context) ([]DeletionReceipt, error)
	CompleteResourceDeletion(context.Context, string) error
}
type ResourceArtifactCleaner interface {
	CleanResourceArtifacts(context.Context, DeletionReceipt) error
}

type ResourceDeletionService struct {
	Store ResourceDeletionStore
	Files ResourceArtifactCleaner
	Busy  func(DeletionReceipt) bool
	Log   func(string, error)
	mu    sync.Mutex
	once  sync.Once
	done  chan struct{}
}

func (s *ResourceDeletionService) Delete(ctx context.Context, user int, kind, id string, vulnerabilities bool) (DeletionResult, error) {
	out := DeletionResult{ID: id}
	if user <= 0 {
		return out, ErrInvalidInput
	}
	if kind == "conversation" {
		if !validConversationID(id) {
			return out, ErrInvalidInput
		}
	} else if n, err := strconv.ParseInt(id, 10, 64); err != nil || n <= 0 || strconv.FormatInt(n, 10) != id {
		return out, ErrInvalidInput
	}
	switch kind {
	case "tool", "task_tool", "approval":
		n, _ := strconv.ParseInt(id, 10, 64)
		err := s.Store.DeleteRecord(ctx, user, kind, n)
		out.OK = err == nil
		return out, err
	case "conversation", "task", "task_conversation":
	default:
		return out, ErrInvalidInput
	}
	item, err := s.Store.DeleteResource(ctx, user, kind, id, vulnerabilities)
	if err != nil {
		return out, err
	}
	s.clean(ctx, &item)
	out.OK, out.CleanupPending = true, item.CleanupPending
	return out, nil
}

func (s *ResourceDeletionService) Batch(ctx context.Context, user int, kind string, ids []string, vulnerabilities bool) ([]DeletionResult, error) {
	if user <= 0 || len(ids) == 0 {
		return nil, ErrInvalidInput
	}
	out := []DeletionResult{}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		item, err := s.Delete(ctx, user, kind, id, vulnerabilities)
		if err != nil {
			item.Error = "删除失败，请重试"
			if errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrTaskNotFound) || errors.Is(err, ErrConversationNotFound) || errors.Is(err, ErrDeletionBusy) {
				item.Error = err.Error()
			}
			if s.Log != nil {
				s.Log("AI resource deletion failed", err)
			}
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *ResourceDeletionService) clean(ctx context.Context, item *DeletionReceipt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !item.CleanupPending || s.Files == nil || time.Now().Before(item.ReadyAfter) || s.Busy != nil && s.Busy(*item) {
		return
	}
	if err := s.Files.CleanResourceArtifacts(ctx, *item); err != nil {
		if s.Log != nil {
			s.Log("AI artifact cleanup will retry", err)
		}
		return
	}
	if err := s.Store.CompleteResourceDeletion(ctx, item.ID); err == nil {
		item.CleanupPending = false
	}
}
func (s *ResourceDeletionService) Start(ctx context.Context) {
	s.once.Do(func() {
		s.done = make(chan struct{})
		go func() {
			defer close(s.done)
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				items, err := s.Store.PendingResourceDeletions(ctx)
				if err == nil {
					for i := range items {
						if ctx.Err() != nil {
							return
						}
						s.clean(ctx, &items[i])
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	})
}
func (s *ResourceDeletionService) Wait(ctx context.Context) error {
	if s.done == nil {
		return nil
	}
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *ResourceDeletionService) Done() <-chan struct{} { return s.done }
