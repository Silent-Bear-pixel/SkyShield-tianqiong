package httpoutbound

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/yyhuni/lunafox/engine-go/httpclient"
)

type ProxyHealth struct {
	Attempts, Successes, Failures uint64
	LatencyMS                     float64
	InFlight                      int
	State                         string
	LastUsedAt, CooldownUntil     *time.Time
}

type proxyEntry struct {
	url                           *url.URL
	mu                            sync.Mutex
	attempts, successes, failures uint64
	latency                       time.Duration
	inFlight, consecutiveFailures int
	lastUsed, cooldown            time.Time
}

// Health is keyed by the private canonical URL for the application adapter.
// The settings API maps these to opaque IDs and credential-free addresses.
func (c *ProxyController) Health() map[string]ProxyHealth {
	result := map[string]ProxyHealth{}
	state := c.state.Load()
	if state == nil {
		return result
	}
	for _, entry := range state.entries {
		entry.mu.Lock()
		health := ProxyHealth{Attempts: entry.attempts, Successes: entry.successes, Failures: entry.failures, LatencyMS: float64(entry.latency) / float64(time.Millisecond), InFlight: entry.inFlight, State: "unmeasured"}
		if !entry.lastUsed.IsZero() {
			value := entry.lastUsed
			health.LastUsedAt = &value
		}
		if entry.attempts > 0 {
			health.State = "healthy"
		}
		if entry.consecutiveFailures > 0 {
			health.State = "recovering"
		}
		if time.Now().Before(entry.cooldown) {
			value := entry.cooldown
			health.CooldownUntil = &value
			health.State = "cooldown"
		}
		if !state.enabled {
			health.State = "disabled"
		}
		result[entry.url.String()] = health
		entry.mu.Unlock()
	}
	return result
}

// selectEntry explores unmeasured/recovered entries, then favors low latency,
// successful and less busy proxies. Cooldown is never bypassed when all fail.
func (c *ProxyController) selectEntry(excluded map[*proxyEntry]bool) (*proxyEntry, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	state := c.state.Load()
	if state == nil || !state.override || !state.enabled {
		return nil, nil
	}
	var best *proxyEntry
	var bestScore float64
	now := time.Now()
	for _, entry := range state.entries {
		if excluded[entry] {
			continue
		}
		entry.mu.Lock()
		if now.Before(entry.cooldown) {
			entry.mu.Unlock()
			continue
		}
		latency := entry.latency
		if latency == 0 {
			latency = time.Second
		}
		failureRatio := float64(entry.failures) / float64(max(entry.attempts, 1))
		score := float64(latency) * (1 + failureRatio*4) * float64(1+entry.inFlight)
		if entry.inFlight == 0 && (entry.attempts == 0 || entry.consecutiveFailures > 0) {
			score = 0
		}
		if best == nil || score < bestScore {
			best, bestScore = entry, score
		}
		entry.mu.Unlock()
	}
	if best == nil {
		return nil, errors.New("no healthy HTTP proxy is currently available")
	}
	best.mu.Lock()
	best.inFlight++
	best.lastUsed = now
	best.mu.Unlock()
	return best, nil
}

func (entry *proxyEntry) observe(elapsed time.Duration, failed, cancelled bool) {
	entry.mu.Lock()
	defer entry.mu.Unlock()
	entry.inFlight--
	if cancelled {
		return
	}
	entry.attempts++
	if failed {
		entry.failures++
		entry.consecutiveFailures++
		entry.cooldown = time.Now().Add(min(time.Minute, 5*time.Second*time.Duration(1<<min(entry.consecutiveFailures-1, 4))))
		return
	}
	entry.successes++
	entry.consecutiveFailures = 0
	entry.cooldown = time.Time{}
	if entry.latency == 0 {
		entry.latency = elapsed
	} else {
		entry.latency = (entry.latency*3 + elapsed) / 4
	}
}

type poolProxyKey struct{}
type poolTransport struct {
	controller *ProxyController
	base       *http.Transport
}

func (c *ProxyController) newPoolRelay() (*LocalRelay, error) {
	base := httpclient.CloneDefaultTransport()
	// This hop forwards the originating client's compression policy, including
	// deliberate omission in raw HTTP replay; it must not invent gzip headers.
	base.DisableCompression = true
	base.Proxy = func(req *http.Request) (*url.URL, error) {
		proxy, _ := req.Context().Value(poolProxyKey{}).(*url.URL)
		return proxy, nil
	}
	// The originating client owns its first-response timeout (for example the
	// model provider's configured SSE timeout); the relay must not shorten it.
	base.ResponseHeaderTimeout = 0
	base.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	return newLocalRelay(context.Background(), func(*http.Request) (*url.URL, error) { return nil, nil }, &poolTransport{controller: c, base: base}, c.dialPoolTunnel)
}

func (t *poolTransport) CloseIdleConnections() { t.base.CloseIdleConnections() }

func (t *poolTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	request = request.Clone(request.Context())
	if _, explicit := request.Header["User-Agent"]; !explicit {
		// Browser defaults belong to managed clients. A transparent proxy must
		// not insert Go-http-client when a raw/custom client omitted this header.
		request.Header["User-Agent"] = []string{""}
	}
	excluded := map[*proxyEntry]bool{}
	for {
		if err := request.Context().Err(); err != nil {
			return nil, err
		}
		entry, err := t.controller.selectEntry(excluded)
		if err != nil {
			return nil, err
		}
		if entry == nil {
			// A retained relay URL must still honor a live disable/clear.
			var proxy *url.URL
			if state := t.controller.state.Load(); state == nil || !state.override {
				proxy, err = http.ProxyFromEnvironment(request)
				if err != nil {
					return nil, err
				}
			}
			out := request.Clone(context.WithValue(request.Context(), poolProxyKey{}, proxy))
			return t.base.RoundTrip(out)
		}
		excluded[entry] = true
		out := request.Clone(context.WithValue(request.Context(), poolProxyKey{}, entry.url))
		started := time.Now()
		response, err := t.base.RoundTrip(out)
		failed := err != nil || response.StatusCode == http.StatusProxyAuthRequired
		entry.observe(time.Since(started), failed, request.Context().Err() != nil)
		if !failed {
			return response, nil
		}
		// Replaying requests that may change data is unsafe. Only bodyless read
		// requests can fail over here; CONNECT failover happens before payload.
		canRetry := (request.Method == http.MethodGet || request.Method == http.MethodHead || request.Method == http.MethodOptions) && (request.Body == nil || request.Body == http.NoBody)
		if !canRetry {
			return response, err
		}
		if response != nil {
			response.Body.Close()
		}
	}
}

func (c *ProxyController) dialPoolTunnel(ctx context.Context, target string, _ *url.URL) (net.Conn, error) {
	excluded := map[*proxyEntry]bool{}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, err := c.selectEntry(excluded)
		if err != nil {
			return nil, err
		}
		if entry == nil {
			var proxy *url.URL
			if state := c.state.Load(); state == nil || !state.override {
				proxy, err = http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: "https", Host: target}})
				if err != nil {
					return nil, err
				}
			}
			return dialTunnel(ctx, target, proxy)
		}
		excluded[entry] = true
		attemptCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		started := time.Now()
		conn, err := dialTunnel(attemptCtx, target, entry.url)
		entry.observe(time.Since(started), err != nil, ctx.Err() != nil)
		cancel()
		if err == nil {
			return conn, nil
		}
	}
}
