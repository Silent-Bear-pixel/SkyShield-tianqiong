package ocisignature

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
	"github.com/yyhuni/lunafox/contracts/ociartifact"
)

type trustTransportFunc func(*http.Request) (*http.Response, error)

func (f trustTransportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProductionVerifierConstructionWorksOffline(t *testing.T) {
	var calls atomic.Int32
	old := http.DefaultTransport
	http.DefaultTransport = trustTransportFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("offline fixture")
	})
	t.Cleanup(func() { http.DefaultTransport = old })
	verifier, err := NewProductionKeylessVerifier(KeylessPolicy{Repository: "yyhuni/lunafox", Workflow: ".github/workflows/public-validate.yml", RefPattern: "refs/heads/main"})
	if err != nil || verifier == nil || calls.Load() != 0 {
		t.Fatalf("constructor contacted the network: calls=%d err=%v", calls.Load(), err)
	}
	if _, err = NewProductionKeylessVerifier(KeylessPolicy{Repository: "invalid"}); err == nil || calls.Load() != 0 {
		t.Fatal("invalid policy must still fail before networking")
	}
}

func TestTrustLoadFailsClosedAndCanRecoverWithoutRestart(t *testing.T) {
	failure := errors.New("proxy refused")
	var calls atomic.Int32
	verifier := &KeylessVerifier{loadRoot: func(ctx context.Context) (root.TrustedMaterial, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > time.Minute {
			t.Error("trust load has no bounded deadline")
		}
		if calls.Add(1) == 1 {
			return nil, failure
		}
		return &root.TrustedRoot{}, nil // no signing keys; only tests loading/cache
	}}
	reference := ociartifact.DigestReference{Registry: "registry.invalid", Repository: "fixture/image", Digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	if err := verifier.VerifyReference(t.Context(), reference); !errors.Is(err, failure) {
		t.Fatalf("verification did not reject unavailable trust: %v", err)
	}
	if verifier.trustedRoot != nil {
		t.Fatal("failure cached as successful trust")
	}
	if _, err := verifier.trustMaterial(t.Context()); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := verifier.trustMaterial(t.Context()); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if calls.Load() != 2 {
		t.Fatalf("successful trust not reused: %d", calls.Load())
	}
}

func TestTrustWaiterCancellationDoesNotCancelAnotherLoad(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	verifier := &KeylessVerifier{loadRoot: func(context.Context) (root.TrustedMaterial, error) {
		calls.Add(1)
		close(started)
		<-release
		return &root.TrustedRoot{}, nil
	}}
	done := make(chan error, 1)
	go func() { _, err := verifier.trustMaterial(t.Context()); done <- err }()
	<-started
	ctx, cancel := context.WithCancel(t.Context())
	waiter := make(chan error, 1)
	go func() { _, err := verifier.trustMaterial(ctx); waiter <- err }()
	cancel()
	if err := <-waiter; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("overlapping trust fetches: %d", calls.Load())
	}
}

func TestTrustHTTPRequestsHonorVerificationCancellation(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := fetcher.NewDefaultFetcher()
	client.SetHTTPClient(trustHTTPClient{ctx: ctx, client: server.Client()})
	done := make(chan error, 1)
	go func() { _, err := client.DownloadFile(server.URL+"/15.root.json", 4096, time.Minute); done <- err }()
	<-started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation lost: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("TUF request outlived verification context")
	}
}

func TestEmptyTrustNeverEnablesVerification(t *testing.T) {
	for _, verifier := range []*KeylessVerifier{{}, {loadRoot: func(context.Context) (root.TrustedMaterial, error) { return nil, nil }}} {
		if _, err := verifier.trustMaterial(t.Context()); err == nil {
			t.Fatal("accepted empty trust")
		}
	}
}
