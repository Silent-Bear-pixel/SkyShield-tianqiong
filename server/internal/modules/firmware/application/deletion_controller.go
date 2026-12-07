package application

import (
	"context"
	"sync"
	"time"
)

// Durable receipts make cleanup retryable after cancellation, filesystem
// errors or restart. Local writers must finish flushing before reclamation.
type DeletionController struct {
	Store   DeletionStore
	Files   ArtifactCleaner
	Busy    func(int64) bool
	mu      sync.Mutex
	uploads map[string]int
	once    sync.Once
	done    chan struct{}
}

func (c *DeletionController) BeginUpload(project string) func() {
	c.mu.Lock()
	if c.uploads == nil {
		c.uploads = map[string]int{}
	}
	c.uploads[project]++
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.uploads[project]--
		if c.uploads[project] == 0 {
			delete(c.uploads, project)
		}
	}
}
func (c *DeletionController) Clean(ctx context.Context, item *Deletion) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !item.CleanupPending || c.Files == nil || ctx.Err() != nil {
		return
	}
	if item.Kind == "run" && c.Busy != nil && c.Busy(item.TaskID) {
		return
	}
	if item.Kind == "project" {
		if c.uploads[item.ProjectID] > 0 {
			return
		}
		ready, err := c.Store.ProjectCleanupReady(ctx, item.ProjectID)
		if err != nil || !ready {
			return
		}
	}
	if c.Files.CleanArtifacts(ctx, *item) == nil && c.Store.CompleteDeletion(ctx, item.ID) == nil {
		item.CleanupPending = false
	}
}
func (c *DeletionController) Start(ctx context.Context) {
	c.once.Do(func() {
		c.done = make(chan struct{})
		go func() {
			defer close(c.done)
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				items, err := c.Store.PendingDeletions(ctx)
				if err == nil {
					for i := range items {
						if ctx.Err() != nil {
							return
						}
						c.Clean(ctx, &items[i])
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
func (c *DeletionController) Wait(ctx context.Context) error {
	if c.done == nil {
		return nil
	}
	select {
	case <-c.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (c *DeletionController) Done() <-chan struct{} { return c.done }
