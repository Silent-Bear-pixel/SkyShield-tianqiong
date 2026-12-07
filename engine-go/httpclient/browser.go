// Package httpclient supplies shared HTTP defaults for managed requests and
// engine commands. Explicit application headers always take precedence.
package httpclient

import (
	"math/rand/v2"
	"net/http"
	"strings"
)

var browserUserAgents = [...]string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:132.0) Gecko/20100101 Firefox/132.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
}

func RandomUserAgent() string { return browserUserAgents[rand.IntN(len(browserUserAgents))] }

// DefaultHeaders returns a copy and does not replace explicit headers, including
// an explicitly empty User-Agent used by raw request tools. Accept remains
// protocol-neutral: JSON, SSE, downloads and browser navigation have different
// requirements. Compression is owned by the underlying transport.
func DefaultHeaders(header http.Header) http.Header {
	header = header.Clone()
	if header == nil {
		header = make(http.Header)
	}
	if !hasHeader(header, "User-Agent") {
		header.Set("User-Agent", RandomUserAgent())
	}
	if !hasHeader(header, "Accept") {
		header.Set("Accept", "*/*")
	}
	return header
}

func hasHeader(header http.Header, name string) bool {
	for key := range header {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

// CommandHeaders chooses once per command, keeping a browser identity stable
// across its requests. User-supplied header bytes and order are preserved.
func CommandHeaders(headers []string) []string {
	out := append([]string(nil), headers...)
	for _, line := range headers {
		name, _, found := strings.Cut(line, ":")
		if found && strings.EqualFold(strings.TrimSpace(name), "User-Agent") {
			return out
		}
	}
	return append(out, "User-Agent: "+RandomUserAgent())
}

type browserTransport struct{ base http.RoundTripper }

func WithBrowserHeaders(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if _, ok := base.(*browserTransport); ok {
		return base
	}
	return &browserTransport{base: base}
}

func (t *browserTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	out := request.Clone(request.Context())
	out.Header = DefaultHeaders(request.Header)
	return t.base.RoundTrip(out)
}

func (t *browserTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// Clone preserves transport settings for consumers that need a custom TLS,
// proxy or dial policy; they wrap the configured clone again before use.
func (t *browserTransport) Clone() *http.Transport { return cloneTransport(t.base) }

func CloneDefaultTransport() *http.Transport { return cloneTransport(http.DefaultTransport) }

func cloneTransport(base http.RoundTripper) *http.Transport {
	if cloner, ok := base.(interface{ Clone() *http.Transport }); ok {
		return cloner.Clone()
	}
	return (&http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true}).Clone()
}
