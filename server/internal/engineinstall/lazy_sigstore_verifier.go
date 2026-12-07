package engineinstall

import (
	"context"
	"fmt"
	"sync"

	"github.com/yyhuni/lunafox/contracts/ociartifact"
	"golang.org/x/sync/singleflight"
)

type sigstoreReferenceVerifier interface {
	DigestReferenceSignatureVerifier
	DigestReferenceSignatureTransportVerifier
}

// NewLazyProductionSigstoreKeylessVerifier loads the production trust material
// when an installation actually verifies a signature. Serving installed Engines
// must not depend on the availability of the public TUF service at startup.
// Initialization and signature failures still reject the installation.
func NewLazyProductionSigstoreKeylessVerifier(policy SigstoreKeylessPolicy) DigestReferenceSignatureVerifier {
	return &lazySigstoreKeylessVerifier{
		create: func() (sigstoreReferenceVerifier, error) {
			return NewProductionSigstoreKeylessVerifier(policy)
		},
	}
}

type lazySigstoreKeylessVerifier struct {
	create func() (sigstoreReferenceVerifier, error)
	mu     sync.RWMutex
	value  sigstoreReferenceVerifier
	init   singleflight.Group
}

func (verifier *lazySigstoreKeylessVerifier) cached() sigstoreReferenceVerifier {
	verifier.mu.RLock()
	defer verifier.mu.RUnlock()
	return verifier.value
}

func (verifier *lazySigstoreKeylessVerifier) load(ctx context.Context) (sigstoreReferenceVerifier, error) {
	if ctx == nil {
		return nil, fmt.Errorf("signature verification context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ready := verifier.cached(); ready != nil {
		return ready, nil
	}
	result := verifier.init.DoChan("trusted-root", func() (any, error) {
		if ready := verifier.cached(); ready != nil {
			return ready, nil
		}
		ready, err := verifier.create()
		if err != nil {
			return nil, fmt.Errorf("initialize production Engine signature verifier: %w", err)
		}
		if ready == nil {
			return nil, fmt.Errorf("production Engine signature verifier is required")
		}
		verifier.mu.Lock()
		verifier.value = ready
		verifier.mu.Unlock()
		return ready, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case initialized := <-result:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if initialized.Err != nil {
			return nil, initialized.Err
		}
		return initialized.Val.(sigstoreReferenceVerifier), nil
	}
}

func (verifier *lazySigstoreKeylessVerifier) VerifyReference(ctx context.Context, reference ociartifact.DigestReference) error {
	ready, err := verifier.load(ctx)
	if err != nil {
		return err
	}
	return ready.VerifyReference(ctx, reference)
}

func (verifier *lazySigstoreKeylessVerifier) VerifyReferenceWithTransport(ctx context.Context, identity, transport ociartifact.DigestReference) error {
	ready, err := verifier.load(ctx)
	if err != nil {
		return err
	}
	return ready.VerifyReferenceWithTransport(ctx, identity, transport)
}
