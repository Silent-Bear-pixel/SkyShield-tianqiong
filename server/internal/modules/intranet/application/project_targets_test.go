package application

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestProjectTargetInputs(t *testing.T) {
	targets, err := normalizeTargetInputs([]string{" 192.0.2.1 ", "", "192.0.2.4/30", "APP.Example.Internal.", "app.example.internal"})
	if err != nil || !slices.Equal(targets, []string{"192.0.2.1", "192.0.2.4/30", "app.example.internal"}) {
		t.Fatalf("target normalization failed: %v %v", targets, err)
	}
	for _, value := range []string{"https://app.example.internal/", "192.0.2.1;id", "*.example.internal", "a.example.internal:443", "fe80::1%eth0", "0.0.0.0/0", "bad address"} {
		if _, err := normalizeTargetInputs([]string{value}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid target %q accepted: %v", value, err)
		}
	}
	f := Facade{LookupNetIP: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip" || host != "app.example.internal" {
			t.Fatalf("unexpected DNS query: %s %s", network, host)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("DNS query has no deadline")
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("::ffff:192.0.2.10"), netip.MustParseAddr("2001:db8::1")}, nil
	}}
	networks, err := f.resolveTargetInputs(context.Background(), targets)
	if err != nil || !slices.Equal(networks, []string{"192.0.2.1/32", "192.0.2.10/32", "192.0.2.4/30", "2001:db8::1/128"}) {
		t.Fatalf("resolved scope is incorrect: %v %v", networks, err)
	}
	f.LookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("224.0.0.1")}, nil
	}
	if _, err := f.resolveTargetInputs(context.Background(), targets); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid resolved address accepted: %v", err)
	}
}
