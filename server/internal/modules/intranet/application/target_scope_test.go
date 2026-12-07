package application

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"testing"
)

func TestTargetScopeWithoutProjectQuantityLimits(t *testing.T) {
	targets := make([]string, 5000)
	for i := range targets {
		targets[i] = "host" + big.NewInt(int64(i)).String() + ".example.internal"
	}
	got, err := normalizeTargetInputs(targets)
	if err != nil || !slices.Equal(got, targets) {
		t.Fatalf("large configured target list rejected: %v", err)
	}
	scope, err := NewTargetScope([]string{"198.18.0.0/16", "198.18.1.0/24", "198.18.0.1", "2001:db8::/64"})
	if err != nil {
		t.Fatal(err)
	}
	want := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(65536))
	if scope.Count().Cmp(want) != 0 || len(scope.Prefixes()) != 2 {
		t.Fatalf("incorrect overlapping network count: %s", scope.Count())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	batches := 0
	for batch, err := range scope.Batches(ctx) {
		if batches == 1 {
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("large scope did not stop when cancelled: %v", err)
			}
			break
		}
		if err != nil || len(batch) != TargetBatchSize {
			t.Fatalf("unexpected first batch: %d %v", len(batch), err)
		}
		batches++
		cancel()
	}
	if batches != 1 {
		t.Fatal("large scope was not processed lazily")
	}
}

func TestTargetScopePreservesHolesAndCombinesAdjacentPrefixes(t *testing.T) {
	raw, _ := json.Marshal([]string{"192.0.2.0/25", "192.0.2.128/25", "2001:db8::/126"})
	p := Project{CIDRs: raw}
	scope, err := SelectTargetScope(p, []string{"192.0.2.0/24", "2001:db8::2/127"})
	if err != nil || scope.Count().Int64() != 258 || !scope.ContainsIP("192.0.2.255") || scope.ContainsIP("2001:db8::1") {
		t.Fatalf("scope membership changed while combining prefixes: %v", err)
	}
	if scope.ContainsIP("2001:db8::2%eth0") || scope.ContainsIP("::ffff:192.0.2.1") {
		t.Fatal("noncanonical addresses were accepted by the selected scope")
	}
	raw, _ = json.Marshal([]string{"192.0.2.0/26", "192.0.2.128/25"})
	if _, err := SelectTargetScope(Project{CIDRs: raw}, []string{"192.0.2.0/24"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a gap in the project scope was accepted: %v", err)
	}
}
