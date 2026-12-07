package infrastructure

import (
	"context"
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

func replayTunnel(t *testing.T, upstreamAddress string, observe func(string)) *url.URL {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", 400)
			return
		}
		observe(r.Host)
		upstream, err := net.DialTimeout("tcp", upstreamAddress, time.Second)
		if err != nil {
			http.Error(w, "fixture unavailable", 502)
			return
		}
		defer upstream.Close()
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer client.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		done := make(chan struct{})
		go func() { _, _ = io.Copy(upstream, client); close(done) }()
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
		<-done
	}))
	t.Cleanup(proxy.Close)
	u, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestResolvedAddressProxyExclusionAndExplicitProxy(t *testing.T) {
	for _, exclude := range []bool{true, false} {
		name := "explicit_proxy"
		if exclude {
			name = "resolved_ip_exclusion"
		}
		t.Run(name, func(t *testing.T) {
			var calls, proxyCalls, ipChecks atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.WriteString(w, "local response")
			}))
			defer target.Close()
			proxy := replayTunnel(t, target.Listener.Addr().String(), func(string) { proxyCalls.Add(1) })
			p := prepared(t, strings.Replace(target.URL, "127.0.0.1", "localhost", 1), get("virtual.test"), true)
			transport := &RawTransport{Proxy: func(r *http.Request) (*url.URL, error) {
				if net.ParseIP(r.URL.Hostname()) != nil {
					ipChecks.Add(1)
					if exclude {
						return nil, nil
					}
				}
				return proxy, nil
			}}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			result := transport.Send(ctx, p, nil)
			if result.ErrorCode != "" || result.StatusCode != 200 || calls.Load() != 1 || ipChecks.Load() == 0 {
				t.Fatalf("routing failed: %+v, calls=%d ipChecks=%d", result, calls.Load(), ipChecks.Load())
			}
			if exclude && proxyCalls.Load() != 0 || !exclude && proxyCalls.Load() != 1 {
				t.Fatalf("proxy selection ignored: exclude=%v proxyCalls=%d", exclude, proxyCalls.Load())
			}
		})
	}
}

func TestOmittedPortConnectsWithoutRewritingTargetOrHost(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			received := make(chan string, 1)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received <- r.Host
				_, _ = io.WriteString(w, "ok")
			})
			var target *httptest.Server
			port := "80"
			if scheme == "https" {
				port = "443"
				target = httptest.NewTLSServer(handler)
			} else {
				target = httptest.NewServer(handler)
			}
			defer target.Close()
			connected := make(chan string, 1)
			proxy := replayTunnel(t, target.Listener.Addr().String(), func(address string) { connected <- address })
			inputURL := scheme + "://127.0.0.1/"
			p := prepared(t, inputURL, get("virtual.test"), false)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			result := (&RawTransport{Proxy: func(*http.Request) (*url.URL, error) { return proxy, nil }}).Send(ctx, p, nil)
			if result.ErrorCode != "" || result.StatusCode != 200 {
				t.Fatalf("missing-port URL failed: %+v", result)
			}
			if address := <-connected; address != "127.0.0.1:"+port {
				t.Fatalf("incorrect socket service: %s", address)
			}
			if host := <-received; host != "virtual.test" || p.Target.String() != inputURL || result.RequestRaw != get("virtual.test") {
				t.Fatalf("target or Host rewritten: target=%s host=%s", p.Target, host)
			}
		})
	}
}
