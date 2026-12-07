package application

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/yyhuni/lunafox/server/internal/modules/system/domain"
)

var (
	ErrHTTPProxyForbidden    = errors.New("HTTP proxy settings require an active superuser")
	ErrHTTPProxyInvalidInput = errors.New("HTTP proxy settings input is invalid")
	ErrHTTPProxyURLRequired  = errors.New("an HTTP proxy URL is required when the proxy is enabled")
)

const httpProxyCredentialScope = "tianqiong/system/http-proxy/v1"

type HTTPProxySettingsAuthorizer interface {
	IsActiveSuperuser(context.Context, int) (bool, error)
}

type HTTPProxySecretCodec interface {
	Seal(scope, secret string) ([]byte, error)
	Open(scope string, encrypted []byte) (string, error)
}

type HTTPProxyRuntime interface {
	Set(enabled bool, proxyURL string) error
	UseEnvironment()
}

type HTTPProxyHealthReader interface {
	ProxyHealth() map[string]domain.HTTPProxyHealth
}

type HTTPProxySettingsUpdate struct {
	Enabled   bool
	ProxyURLs []string
	// Nil retains all saved entries; an explicit empty list retains none.
	RetainProxyIDs []string
}

type HTTPProxyEntryView struct {
	ID      string
	Address string
	Health  domain.HTTPProxyHealth
}

type HTTPProxySettingsView struct {
	Enabled    bool
	Configured bool
	Proxies    []HTTPProxyEntryView
	UpdatedAt  *time.Time
}

type HTTPProxySettingsService struct {
	mu         sync.Mutex
	store      domain.HTTPProxySettingsRepository
	authorizer HTTPProxySettingsAuthorizer
	codec      HTTPProxySecretCodec
	runtime    HTTPProxyRuntime
}

func NewHTTPProxySettingsService(
	store domain.HTTPProxySettingsRepository,
	authorizer HTTPProxySettingsAuthorizer,
	codec HTTPProxySecretCodec,
	runtime HTTPProxyRuntime,
) *HTTPProxySettingsService {
	if store == nil || authorizer == nil || codec == nil || runtime == nil {
		panic("HTTP proxy settings dependencies are required")
	}
	return &HTTPProxySettingsService{store: store, authorizer: authorizer, codec: codec, runtime: runtime}
}

// Initialize restores the saved policy before background workers and HTTP
// requests are started. An absent row preserves the process environment's
// existing HTTP_PROXY/HTTPS_PROXY behavior.
func (service *HTTPProxySettingsService) Initialize(ctx context.Context) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	settings, err := service.store.GetHTTPProxySettings(ctx)
	if err != nil {
		return fmt.Errorf("load system HTTP proxy settings: %w", err)
	}
	if settings == nil {
		service.runtime.UseEnvironment()
		return nil
	}
	proxyURL := ""
	if len(settings.EncryptedProxyURL) > 0 {
		proxyURL, err = service.codec.Open(httpProxyCredentialScope, settings.EncryptedProxyURL)
		if err != nil {
			if settings.Enabled {
				return fmt.Errorf("decrypt enabled system HTTP proxy settings: %w", err)
			}
			proxyURL = ""
		}
	}
	if err := service.runtime.Set(settings.Enabled, proxyURL); err != nil {
		return fmt.Errorf("restore system HTTP proxy settings: %w", err)
	}
	return nil
}

func (service *HTTPProxySettingsService) Get(ctx context.Context, userID int) (HTTPProxySettingsView, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.authorize(ctx, userID); err != nil {
		return HTTPProxySettingsView{}, err
	}
	settings, err := service.store.GetHTTPProxySettings(ctx)
	if err != nil {
		return HTTPProxySettingsView{}, fmt.Errorf("read system HTTP proxy settings: %w", err)
	}
	return service.view(settings)
}

func (service *HTTPProxySettingsService) Update(ctx context.Context, userID int, input HTTPProxySettingsUpdate) (HTTPProxySettingsView, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.authorize(ctx, userID); err != nil {
		return HTTPProxySettingsView{}, err
	}
	settings, err := service.store.GetHTTPProxySettings(ctx)
	if err != nil {
		return HTTPProxySettingsView{}, fmt.Errorf("read current system HTTP proxy settings: %w", err)
	}
	previous, err := service.savedURLs(settings)
	if err != nil {
		return HTTPProxySettingsView{}, err
	}
	retained := map[string]bool{}
	if input.RetainProxyIDs == nil {
		for _, value := range previous {
			retained[proxyEntryID(value)] = true
		}
	} else {
		available := map[string]bool{}
		for _, value := range previous {
			available[proxyEntryID(value)] = true
		}
		for _, id := range input.RetainProxyIDs {
			if !available[id] {
				return HTTPProxySettingsView{}, fmt.Errorf("%w: saved proxy entry no longer exists; refresh settings", ErrHTTPProxyInvalidInput)
			}
			retained[id] = true
		}
	}
	urls := []string{}
	for _, value := range previous {
		if retained[proxyEntryID(value)] {
			urls = append(urls, value)
		}
	}
	for index, raw := range input.ProxyURLs {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		normalized, normalizeErr := domain.NormalizeHTTPProxyURL(raw)
		if normalizeErr != nil {
			return HTTPProxySettingsView{}, fmt.Errorf("%w: proxy line %d must be a valid HTTP or HTTPS proxy URL", ErrHTTPProxyInvalidInput, index+1)
		}
		urls = append(urls, normalized)
	}
	urls = uniqueProxyURLs(urls)
	if input.Enabled && len(urls) == 0 {
		return HTTPProxySettingsView{}, ErrHTTPProxyURLRequired
	}
	var encrypted []byte
	if len(urls) > 0 {
		encrypted, err = service.codec.Seal(httpProxyCredentialScope, strings.Join(urls, "\n"))
		if err != nil {
			return HTTPProxySettingsView{}, fmt.Errorf("encrypt HTTP proxy pool: %w", err)
		}
	}
	if err := service.runtime.Set(input.Enabled, strings.Join(urls, "\n")); err != nil {
		return HTTPProxySettingsView{}, fmt.Errorf("apply HTTP proxy pool: %w", err)
	}
	updated := domain.HTTPProxySettings{Enabled: input.Enabled, EncryptedProxyURL: encrypted}
	if err := service.store.SaveHTTPProxySettings(ctx, updated, userID); err != nil {
		if settings == nil {
			service.runtime.UseEnvironment()
		} else {
			_ = service.runtime.Set(settings.Enabled, strings.Join(previous, "\n"))
		}
		return HTTPProxySettingsView{}, fmt.Errorf("save HTTP proxy pool: %w", err)
	}
	saved, err := service.store.GetHTTPProxySettings(ctx)
	if err != nil {
		return HTTPProxySettingsView{}, fmt.Errorf("read saved HTTP proxy pool: %w", err)
	}
	return service.view(saved)
}

func (service *HTTPProxySettingsService) Clear(ctx context.Context, userID int) (HTTPProxySettingsView, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.authorize(ctx, userID); err != nil {
		return HTTPProxySettingsView{}, err
	}
	updated := domain.HTTPProxySettings{Enabled: false}
	if err := service.store.SaveHTTPProxySettings(ctx, updated, userID); err != nil {
		return HTTPProxySettingsView{}, fmt.Errorf("clear system HTTP proxy settings: %w", err)
	}
	if err := service.runtime.Set(false, ""); err != nil {
		return HTTPProxySettingsView{}, fmt.Errorf("disable system HTTP proxy settings: %w", err)
	}
	saved, err := service.store.GetHTTPProxySettings(ctx)
	if err != nil {
		return HTTPProxySettingsView{}, fmt.Errorf("read cleared system HTTP proxy settings: %w", err)
	}
	return service.view(saved)
}

func (service *HTTPProxySettingsService) view(settings *domain.HTTPProxySettings) (HTTPProxySettingsView, error) {
	view := HTTPProxySettingsView{Proxies: []HTTPProxyEntryView{}}
	if settings == nil {
		return view, nil
	}
	view.Enabled = settings.Enabled
	if !settings.UpdatedAt.IsZero() {
		updated := settings.UpdatedAt.UTC()
		view.UpdatedAt = &updated
	}
	urls, err := service.savedURLs(settings)
	if err != nil {
		return HTTPProxySettingsView{}, err
	}
	view.Configured = len(urls) > 0
	health := map[string]domain.HTTPProxyHealth{}
	if reader, ok := service.runtime.(HTTPProxyHealthReader); ok {
		health = reader.ProxyHealth()
	}
	for _, raw := range urls {
		status, found := health[raw]
		if !found {
			status.State = "unmeasured"
		}
		if !settings.Enabled {
			status.State = "disabled"
		}
		view.Proxies = append(view.Proxies, HTTPProxyEntryView{ID: proxyEntryID(raw), Address: domain.SafeHTTPProxyAddress(raw), Health: status})
	}
	return view, nil
}

// The existing encrypted text column now stores a newline-delimited pool.
// An existing single URL is already a valid one-entry pool; no credential
// migration, plaintext backfill or destructive schema change is necessary.
func (service *HTTPProxySettingsService) savedURLs(settings *domain.HTTPProxySettings) ([]string, error) {
	if settings == nil || len(settings.EncryptedProxyURL) == 0 {
		return nil, nil
	}
	plain, err := service.codec.Open(httpProxyCredentialScope, settings.EncryptedProxyURL)
	if err != nil {
		return nil, fmt.Errorf("decrypt saved HTTP proxy pool: %w", err)
	}
	urls := []string{}
	for _, raw := range strings.Split(plain, "\n") {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		normalized, err := domain.NormalizeHTTPProxyURL(raw)
		if err != nil {
			return nil, fmt.Errorf("saved HTTP proxy pool is invalid")
		}
		urls = append(urls, normalized)
	}
	return uniqueProxyURLs(urls), nil
}

func uniqueProxyURLs(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func proxyEntryID(raw string) string {
	digest := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(digest[:])
}

func (service *HTTPProxySettingsService) authorize(ctx context.Context, userID int) error {
	if userID <= 0 {
		return ErrHTTPProxyForbidden
	}
	allowed, err := service.authorizer.IsActiveSuperuser(ctx, userID)
	if err != nil {
		return fmt.Errorf("resolve system HTTP proxy settings authority: %w", err)
	}
	if !allowed {
		return ErrHTTPProxyForbidden
	}
	return nil
}
