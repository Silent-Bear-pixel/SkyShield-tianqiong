package agent

import (
	"context"
	"time"
)

type runDeadlineKey struct{}

// WithRunDeadline carries the soft exploration deadline separately from the
// parent's hard cancellation. All sessions, including workflow continuations,
// must share it so they can settle on a still-live context without resetting
// the run budget. An inner run may shorten this deadline, never extend it.
func WithRunDeadline(ctx context.Context, deadline time.Time) context.Context {
	if previous := RunDeadline(ctx); !previous.IsZero() && (deadline.IsZero() || previous.Before(deadline)) {
		return ctx
	}
	return context.WithValue(ctx, runDeadlineKey{}, deadline)
}

func RunDeadline(ctx context.Context) time.Time {
	deadline, _ := ctx.Value(runDeadlineKey{}).(time.Time)
	return deadline
}
