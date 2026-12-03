package ocisignature

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/util"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
)

type trustedRootLoad struct {
	done     chan struct{}
	material root.TrustedMaterial
	err      error
}

// Only successful initialization is retained. A temporary proxy/network error
// rejects verification, but a later installation can retry without a restart.
// Concurrent callers share a load and can cancel their own wait.
func (verifier *KeylessVerifier) trustMaterial(ctx context.Context) (root.TrustedMaterial, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	verifier.mu.Lock()
	if verifier.trustedRoot != nil {
		material := verifier.trustedRoot
		verifier.mu.Unlock()
		return material, nil
	}
	if verifier.loadRoot == nil {
		verifier.mu.Unlock()
		return nil, fmt.Errorf("sigstore trusted root is required")
	}
	if pending := verifier.loading; pending != nil {
		verifier.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-pending.done:
			return pending.material, pending.err
		}
	}
	pending := &trustedRootLoad{done: make(chan struct{})}
	verifier.loading = pending
	verifier.mu.Unlock()

	loadCtx, cancel := context.WithTimeout(ctx, time.Minute)
	material, err := verifier.loadRoot(loadCtx)
	cancel()
	if err == nil && material == nil {
		err = fmt.Errorf("empty trusted material")
	}
	if err != nil {
		material = nil
		err = fmt.Errorf("load Sigstore trusted root: %w", err)
	}
	verifier.mu.Lock()
	if err == nil {
		verifier.trustedRoot = material
	}
	pending.material, pending.err = material, err
	verifier.loading = nil
	close(pending.done)
	verifier.mu.Unlock()
	return material, err
}

// Keep TUF's trust anchor, signature/expiry checks and proxy policy. Only bind
// its HTTP requests to the verification deadline; no stale-root fallback.
func fetchProductionTrustedRoot(ctx context.Context) (root.TrustedMaterial, error) {
	options := tuf.DefaultOptions().WithContext(ctx)
	client := fetcher.NewDefaultFetcher()
	client.SetHTTPUserAgent(util.ConstructUserAgent())
	client.SetHTTPClient(trustHTTPClient{ctx: ctx, client: http.DefaultClient})
	options.Fetcher = client
	return root.FetchTrustedRootWithOptions(options)
}

type trustHTTPClient struct {
	ctx    context.Context
	client *http.Client
}

func (client trustHTTPClient) Do(request *http.Request) (*http.Response, error) {
	return client.client.Do(request.Clone(client.ctx))
}
