package airuntime

import (
	"context"
	"errors"
	"github.com/Autumn-27/norma/llm"
	"strings"
	"sync"
	"testing"
	"time"
)

type permitFixture struct {
	mu       sync.Mutex
	full     bool
	user     int
	kind     string
	released int
}

func (s *permitFixture) ClaimExecution(_ context.Context, user int, _, _, kind string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.user, s.kind = user, kind
	return !s.full, nil
}
func (s *permitFixture) RenewExecution(context.Context, string, string) (bool, error) {
	return true, nil
}
func (s *permitFixture) ReleaseExecution(context.Context, string, string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.released++
	return nil
}

func TestModelPermitUsesBoundOwnerAndConcreteProfile(t *testing.T) {
	store := &permitFixture{}
	g := NewExecutionGovernor(store)
	provider := BindLLMUsageUser(g.ProfileProvider(&recordingProvider{}, "profile-fixture"), 7)
	for _, err := range provider.Stream(t.Context(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatal(err)
		}
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.user != 7 || store.kind != "model:profile-fixture" || store.released != 1 {
		t.Fatalf("wrong permit scope/release: %+v", store)
	}
}

func TestRootAdmissionRejectsCapacityWithoutStartingWork(t *testing.T) {
	g := NewExecutionGovernor(&permitFixture{full: true})
	if _, _, err := g.Acquire(t.Context(), 7, "chat", false); !errors.Is(err, ErrExecutionCapacity) {
		t.Fatalf("unexpected admission: %v", err)
	}
}

func TestCapacityWaitResumesAndReleasesItsPermit(t *testing.T) {
	for _, item := range []struct{ kind, scope string }{
		{"task", "任务执行"}, {"model:profile-fixture", "模型调用"}, {"process", "工具运行器 / MCP"},
	} {
		t.Run(item.kind, func(t *testing.T) {
			t.Parallel()
			store := &permitFixture{full: true}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var messages []string
			ctx = withExecutionProgress(ctx, func(message string) {
				messages = append(messages, message)
				store.mu.Lock()
				store.full = false
				store.mu.Unlock()
			})
			run, release, err := NewExecutionGovernor(store).Acquire(ctx, 7, item.kind, true)
			if err != nil {
				t.Fatal(err)
			}
			if run.Err() != nil || len(messages) != 2 || !strings.Contains(messages[0], "等待"+item.scope+"名额") || !strings.Contains(messages[1], "已获得"+item.scope+"名额") {
				t.Fatalf("wrong admission progress: %v, %v", messages, run.Err())
			}
			release()
			if run.Err() == nil || store.released != 1 {
				t.Fatal("resumed execution did not release its permit")
			}
		})
	}
}

func TestCapacityWaitHonorsCancellationWithoutClaiming(t *testing.T) {
	store := &permitFixture{full: true}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var messages []string
	ctx = withExecutionProgress(ctx, func(message string) {
		messages = append(messages, message)
		cancel()
	})
	_, _, err := NewExecutionGovernor(store).Acquire(ctx, 7, "model", true)
	if !errors.Is(err, context.Canceled) || store.released != 0 || len(messages) != 1 {
		t.Fatalf("cancelled queue acquired or resumed: %v, %v", err, messages)
	}
}
