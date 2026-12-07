package application

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/yyhuni/lunafox/server/internal/airuntime"
)

type taskFailureStore struct {
	TaskStore
	stampError     error
	status, reason string
	finished       int
}

func (s *taskFailureStore) StampTaskStart(_ context.Context, task *Task) (*Task, error) {
	return task, s.stampError
}
func (s *taskFailureStore) HeartbeatTask(context.Context, *Task) (bool, error) { return true, nil }
func (s *taskFailureStore) FinishTask(ctx context.Context, _ *Task, status, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.status, s.reason = status, reason
	s.finished++
	return nil
}

type taskFailureRuntime struct {
	outcome airuntime.TaskOutcome
	err     error
}

func (r taskFailureRuntime) RunTask(context.Context, airuntime.TaskExecution, llm.Provider, string) (airuntime.TaskOutcome, error) {
	return r.outcome, r.err
}

type unusedTaskProvider struct{ llm.Provider }

func TestTaskControllerPersistsFailuresAsPaused(t *testing.T) {
	for _, test := range []struct {
		name, outcome, reason, want string
		runtimeError, stampError    error
	}{
		{"runtime failure", "failed", "规划者调用失败", "paused", errors.New("fixture failure"), nil},
		{"unclassified failure", "", "", "paused", errors.New("fixture failure"), nil},
		{"startup failure", "", "", "paused", nil, errors.New("fixture stamp failure")},
		{"completed", "done", "目标已完成", "done", nil, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &taskFailureStore{stampError: test.stampError}
			runtime := taskFailureRuntime{outcome: airuntime.TaskOutcome{Status: test.outcome, Reason: test.reason}, err: test.runtimeError}
			controller := NewTaskController(store, runtime, func(context.Context, int) (llm.Provider, string, bool, error) {
				return &unusedTaskProvider{}, "fixture", true, nil
			})
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			controller.execute(ctx, cancel, &Task{ID: 1, OwnerUserID: 1})
			if store.finished != 1 || store.status != test.want || store.reason == "" {
				t.Fatalf("persisted outcome: finished=%d status=%q reason=%q", store.finished, store.status, store.reason)
			}
			if test.reason != "" && store.reason != test.reason {
				t.Fatalf("lost original failure reason: %q", store.reason)
			}
		})
	}
}
