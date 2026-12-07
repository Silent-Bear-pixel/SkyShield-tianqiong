package engineinstall

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yyhuni/lunafox/contracts/ociartifact"
)

type lazySignatureDelegate struct {
	verify func(context.Context, ociartifact.DigestReference, ociartifact.DigestReference) error
}

func (delegate lazySignatureDelegate) VerifyReference(ctx context.Context, reference ociartifact.DigestReference) error {
	return delegate.verify(ctx, reference, reference)
}

func (delegate lazySignatureDelegate) VerifyReferenceWithTransport(ctx context.Context, identity, transport ociartifact.DigestReference) error {
	return delegate.verify(ctx, identity, transport)
}

func lazySignatureReference() ociartifact.DigestReference {
	return ociartifact.DigestReference{Registry: "ghcr.io", Repository: "yyhuni/test", Digest: "sha256:" + strings.Repeat("a", 64)}
}

func TestLazySigstoreStartupAndMirrorConfigurationDoNotLoadTrust(t *testing.T) {
	verifier := NewLazyProductionSigstoreKeylessVerifier(SigstoreKeylessPolicy{
		Repository: "yyhuni/lunafox", Workflow: ".github/workflows/public-validate.yml", RefPattern: "refs/heads/main",
	})
	if _, err := WithSignatureRegistry(verifier, "mirror.example"); err != nil {
		t.Fatal(err)
	}
}

func TestLazySigstoreInitializationFailureRejectsAndCanRetry(t *testing.T) {
	loadFailure := errors.New("TUF endpoint unavailable")
	signatureFailure := errors.New("signature invalid")
	var loads, checks int
	verifier := &lazySigstoreKeylessVerifier{create: func() (sigstoreReferenceVerifier, error) {
		loads++
		if loads == 1 {
			return nil, loadFailure
		}
		return lazySignatureDelegate{verify: func(context.Context, ociartifact.DigestReference, ociartifact.DigestReference) error {
			checks++
			return signatureFailure
		}}, nil
	}}
	if err := verifier.VerifyReference(context.Background(), lazySignatureReference()); !errors.Is(err, loadFailure) || checks != 0 {
		t.Fatalf("unavailable trust must reject before signature verification: checks=%d err=%v", checks, err)
	}
	for range 2 {
		if err := verifier.VerifyReference(context.Background(), lazySignatureReference()); !errors.Is(err, signatureFailure) {
			t.Fatalf("signature failure must not become success: %v", err)
		}
	}
	if loads != 2 || checks != 2 {
		t.Fatalf("retry failed initialization but reuse successful initialization: loads=%d checks=%d", loads, checks)
	}
}

func TestLazySigstorePreservesMirrorAndSignedIdentity(t *testing.T) {
	identity := lazySignatureReference()
	var gotIdentity, gotTransport ociartifact.DigestReference
	verifier := &lazySigstoreKeylessVerifier{create: func() (sigstoreReferenceVerifier, error) {
		return lazySignatureDelegate{verify: func(_ context.Context, original, transport ociartifact.DigestReference) error {
			gotIdentity, gotTransport = original, transport
			return nil
		}}, nil
	}}
	mirrored, err := WithSignatureRegistry(verifier, "mirror.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := mirrored.VerifyReference(context.Background(), identity); err != nil {
		t.Fatal(err)
	}
	wantTransport := identity
	wantTransport.Registry = "mirror.example"
	if gotIdentity != identity || gotTransport != wantTransport {
		t.Fatalf("signed identity or mirror changed: identity=%+v transport=%+v", gotIdentity, gotTransport)
	}
	if err := verifier.VerifyReference(context.Background(), identity); err != nil {
		t.Fatal(err)
	}
	if gotIdentity != identity || gotTransport != identity {
		t.Fatal("direct verification must retain the canonical Registry")
	}
}

func TestLazySigstoreConcurrentVerificationLoadsTrustOnce(t *testing.T) {
	var loads, checks atomic.Int32
	verifier := &lazySigstoreKeylessVerifier{create: func() (sigstoreReferenceVerifier, error) {
		loads.Add(1)
		return lazySignatureDelegate{verify: func(context.Context, ociartifact.DigestReference, ociartifact.DigestReference) error {
			checks.Add(1)
			return nil
		}}, nil
	}}
	var wait sync.WaitGroup
	for range 24 {
		wait.Go(func() {
			if err := verifier.VerifyReference(context.Background(), lazySignatureReference()); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	if loads.Load() != 1 || checks.Load() != 24 {
		t.Fatalf("loads=%d checks=%d", loads.Load(), checks.Load())
	}
}

func TestLazySigstoreCanceledCallerDoesNotWaitForTrustNetwork(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	var checks atomic.Int32
	verifier := &lazySigstoreKeylessVerifier{create: func() (sigstoreReferenceVerifier, error) {
		close(started)
		<-release
		return lazySignatureDelegate{verify: func(context.Context, ociartifact.DigestReference, ociartifact.DigestReference) error {
			checks.Add(1)
			return nil
		}}, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- verifier.VerifyReference(ctx, lazySignatureReference()) }()
	<-started
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) || checks.Load() != 0 {
			t.Fatalf("canceled verification must not proceed: checks=%d err=%v", checks.Load(), err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled caller remained blocked by trust initialization")
	}
}

func TestLazySigstoreMissingVerifierFailsClosed(t *testing.T) {
	verifier := &lazySigstoreKeylessVerifier{create: func() (sigstoreReferenceVerifier, error) { return nil, nil }}
	if err := verifier.VerifyReference(context.Background(), lazySignatureReference()); err == nil {
		t.Fatal("a missing verifier must reject the installation")
	}
}
