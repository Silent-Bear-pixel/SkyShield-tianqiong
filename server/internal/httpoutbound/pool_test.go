package httpoutbound

import (
	"bufio"
	"crypto/tls"
	"github.com/yyhuni/lunafox/engine-go/httpclient"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func poolClient(t *testing.T, c *ProxyController) *http.Client {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://fixture.invalid/", nil)
	proxy, err := c.Proxy(req)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // isolated TLS fixture
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 3 * time.Second}
}

func TestDefaultTransportUsesPoolBrowserDefaultsAndPreservesStreaming(t *testing.T) {
	oldTransport, oldController := http.DefaultTransport, DefaultProxyController
	c := NewProxyController()
	DefaultProxyController = c
	t.Cleanup(func() { http.DefaultTransport = oldTransport; DefaultProxyController = oldController; c.Close() })
	if err := InstallDefaultProxy(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.UserAgent(), "Mozilla/5.0") {
			t.Error("default browser header missing on wire")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-done:
		case <-r.Context().Done():
		}
	}))
	defer proxy.Close()
	defer close(done)
	if err := c.Set(true, proxy.URL); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Get("http://fixture.invalid/events")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	line, err := bufio.NewReader(response.Body).ReadString('\n')
	if err != nil || line != "data: first\n" {
		t.Fatalf("SSE was buffered: %q %v", line, err)
	}
	clone := httpclient.CloneDefaultTransport()
	defer clone.CloseIdleConnections()
	if clone.Proxy == nil {
		t.Fatal("transport clone lost live proxy policy")
	}
}

func getPool(t *testing.T, client *http.Client, target string) (int, string) {
	t.Helper()
	response, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(body)
}

func TestPoolFailoverCooldownRecoveryAndAuthentication(t *testing.T) {
	var broken, healthy atomic.Int64
	var recovered atomic.Bool
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		broken.Add(1)
		if recovered.Load() {
			_, _ = io.WriteString(w, "recovered")
			return
		}
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		healthy.Add(1)
		if r.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" {
			t.Error("upstream credentials were not forwarded")
		}
		_, _ = io.WriteString(w, "healthy")
	}))
	defer good.Close()
	goodURL, _ := url.Parse(good.URL)
	goodURL.User = url.UserPassword("user", "pass")
	c := NewProxyController()
	defer c.Close()
	if err := c.Set(true, bad.URL+"\n"+goodURL.String()); err != nil {
		t.Fatal(err)
	}
	client := poolClient(t, c)
	for range 3 {
		status, body := getPool(t, client, "http://fixture.invalid/")
		if status != 200 || body != "healthy" {
			t.Fatalf("request failed: %d %s", status, body)
		}
	}
	if broken.Load() != 1 || healthy.Load() != 3 {
		t.Fatalf("cooldown ignored: %d/%d", broken.Load(), healthy.Load())
	}
	health := c.Health()
	if health[bad.URL].State != "cooldown" || health[bad.URL].Failures != 1 || health[goodURL.String()].Successes != 3 {
		t.Fatalf("wrong health: %+v", health)
	}
	// Expire just the test entry's cooldown; no real sleeping or probing.
	entry := c.state.Load().entries[0]
	entry.mu.Lock()
	entry.cooldown = time.Now().Add(-time.Second)
	entry.mu.Unlock()
	recovered.Store(true)
	_, body := getPool(t, client, "http://fixture.invalid/")
	if body != "recovered" || c.Health()[bad.URL].State != "healthy" {
		t.Fatal("proxy did not recover")
	}
	_, values := c.ChildEnvironment()
	if strings.Contains(values["HTTP_PROXY"], "pass") || strings.Contains(values["HTTP_PROXY"], goodURL.Host) {
		t.Fatal("child environment leaked upstream credentials")
	}
	local, _ := url.Parse(values["HTTP_PROXY"])
	local.User = nil
	response, err := http.Get(local.String())
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusProxyAuthRequired {
		t.Fatal("relay is not authenticated")
	}
}

func TestPoolDoesNotReplayWritesOrTreatTargetErrorsAsProxyFailures(t *testing.T) {
	var alternate atomic.Int64
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(407) }))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { alternate.Add(1); w.WriteHeader(429) }))
	defer good.Close()
	c := NewProxyController()
	defer c.Close()
	if err := c.Set(true, bad.URL+"\n"+good.URL); err != nil {
		t.Fatal(err)
	}
	client := poolClient(t, c)
	response, err := client.Post("http://fixture.invalid/", "application/json", strings.NewReader(`{"operation":"write"}`))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 407 || alternate.Load() != 0 {
		t.Fatal("write was retried")
	}
	status, _ := getPool(t, client, "http://fixture.invalid/")
	if status != 429 || c.Health()[good.URL].Failures != 0 {
		t.Fatal("target rate limit was misclassified as proxy failure")
	}
	if err := c.Set(true, bad.URL); err != nil {
		t.Fatal(err)
	}
	status, _ = getPool(t, client, "http://fixture.invalid/")
	if status != 502 {
		t.Fatal("exhausted pool did not fail closed")
	}
}

func TestPoolPrefersMeasuredQualityAndChangesLive(t *testing.T) {
	var fastHits, slowHits atomic.Int64
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fastHits.Add(1); _, _ = io.WriteString(w, "fast") }))
	defer fast.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slowHits.Add(1)
		time.Sleep(20 * time.Millisecond)
		_, _ = io.WriteString(w, "slow")
	}))
	defer slow.Close()
	c := NewProxyController()
	defer c.Close()
	if err := c.Set(true, slow.URL+"\n"+fast.URL); err != nil {
		t.Fatal(err)
	}
	client := poolClient(t, c)
	for range 6 {
		getPool(t, client, "http://fixture.invalid/")
	}
	if fastHits.Load() != 5 || slowHits.Load() != 1 {
		t.Fatalf("did not select lower latency: %d/%d", fastHits.Load(), slowHits.Load())
	}
	if err := c.Set(true, slow.URL); err != nil {
		t.Fatal(err)
	}
	_, body := getPool(t, client, "http://fixture.invalid/")
	if body != "slow" {
		t.Fatal("removed proxy still selected")
	}
	if err := c.Set(true, "http://fixture.invalid/path\n"+fast.URL); err == nil {
		t.Fatal("invalid pool accepted")
	}
	_, body = getPool(t, client, "http://fixture.invalid/")
	if body != "slow" {
		t.Fatal("invalid update changed active pool")
	}
}

func TestPoolHTTPSConnectFailover(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "TLS fixture") }))
	defer target.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Error("expected CONNECT")
			w.WriteHeader(400)
			return
		}
		upstream, err := net.Dial("tcp", target.Listener.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			upstream.Close()
			t.Error(err)
			return
		}
		defer conn.Close()
		defer upstream.Close()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = rw.Flush()
		go func() { _, _ = io.Copy(upstream, rw); upstream.Close() }()
		_, _ = io.Copy(conn, bufio.NewReader(upstream))
	}))
	defer good.Close()
	c := NewProxyController()
	defer c.Close()
	if err := c.Set(true, bad.URL+"\n"+good.URL); err != nil {
		t.Fatal(err)
	}
	client := poolClient(t, c)
	status, body := getPool(t, client, "https://fixture.invalid/")
	if status != 200 || body != "TLS fixture" || c.Health()[bad.URL].Failures != 1 || c.Health()[good.URL].Successes != 1 {
		t.Fatal("HTTPS failover or health failed")
	}
}

func TestPoolPreservesExplicitHeaderOmission(t *testing.T) {
	seen := make(chan http.Header, 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen <- r.Header.Clone(); w.WriteHeader(200) }))
	defer proxy.Close()
	c := NewProxyController()
	defer c.Close()
	if err := c.Set(true, proxy.URL); err != nil {
		t.Fatal(err)
	}
	client := poolClient(t, c)
	client.Transport.(*http.Transport).DisableCompression = true
	request, _ := http.NewRequest(http.MethodGet, "http://fixture.invalid/raw", nil)
	request.Header["User-Agent"] = []string{""}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	header := <-seen
	if header.Get("User-Agent") != "" || header.Get("Accept-Encoding") != "" {
		t.Fatalf("proxy invented raw request headers: %v", header)
	}
}
