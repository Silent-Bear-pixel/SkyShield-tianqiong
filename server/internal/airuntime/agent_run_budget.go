package airuntime

import (
	"context"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// An explicitly configured deadline stops exploration, not checkpointing.
// Settlement keeps the caller's cancellation and has no extra hard deadline.
// Normal runs have no deadline; user cancellation and shutdown still propagate.
func withAgentRunDeadline(ctx context.Context, deadline time.Time) (context.Context, context.CancelFunc) {
	ctx = agent.WithRunDeadline(ctx, deadline)
	return context.WithCancel(ctx)
}
