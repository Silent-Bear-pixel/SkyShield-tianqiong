package application

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

type runBudgetStore struct {
	Store
	input  CreateRun
	called bool
}

func (s *runBudgetStore) CreateRun(_ context.Context, _ int, _ string, input CreateRun, _ string) (*Run, error) {
	s.input, s.called = input, true
	return &Run{}, nil
}

func TestCreateRunAcceptsUnlimitedBudgets(t *testing.T) {
	for _, limits := range [][2]int{{0, 0}, {0, 600}, {80, 0}, {-1, 0}, {0, -1}} {
		store := &runBudgetStore{}
		facade := Facade{Store: store}
		_, err := facade.CreateRun(t.Context(), 1, uuid.NewString(), CreateRun{RequestID: uuid.NewString(), RevisionID: uuid.NewString(),
			Goal: "audit", WorkerCount: 3, MaxTurns: limits[0], TimeoutSeconds: limits[1]})
		valid := limits[0] >= 0 && limits[1] >= 0
		if (err == nil) != valid || store.called != valid {
			t.Fatalf("limits=%v err=%v called=%v", limits, err, store.called)
		}
		if valid && (store.input.MaxTurns != limits[0] || store.input.TimeoutSeconds != limits[1]) {
			t.Fatal("zero budget gained a fallback limit")
		}
	}
}
