package application

import (
	"context"
	"sync"
	"time"
)

// The database transaction is authoritative. File cleanup is idempotent and
// recoverable from its small receipt, including across a server restart.
type RunDeletionController struct {
	Store RunDeletionStore
	Files RunArtifactCleaner
	Busy  func(int64) bool
	mu    sync.Mutex
	once  sync.Once
	done  chan struct{}
}

func (c *RunDeletionController) Done() <-chan struct{} { return c.done }

func (c *RunDeletionController) Clean(ctx context.Context, item *RunDeletion) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !item.CleanupPending || c.Files == nil || (c.Busy != nil && c.Busy(item.TaskID)) {
		return
	}
	if c.Files.CleanRunArtifacts(ctx, *item) == nil && c.Store.CompleteRunDeletion(ctx, item.ID) == nil {
		item.CleanupPending = false
	}
}
func (c *RunDeletionController) Start(ctx context.Context) {
	c.once.Do(func() {
		c.done = make(chan struct{})
		go func() {
			defer close(c.done)
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				items, err := c.Store.PendingRunDeletions(ctx)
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
func (c *RunDeletionController) Wait(ctx context.Context) error {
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
