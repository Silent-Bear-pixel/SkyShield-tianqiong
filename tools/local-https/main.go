// Local HTTPS edge for native deployments. Uses the same frontend and API as
// HTTP, including streaming uploads, SSE and WebSocket upgrades.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func proxyHandler(target *url.URL) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = r.In.Host
			r.SetXForwarded()
			r.Out.Header.Set("X-Forwarded-Proto", "https")
		},
		// A local listener must never be reached through a host HTTP proxy.
		Transport:     &http.Transport{Proxy: nil, MaxIdleConns: 100, IdleConnTimeout: 90 * time.Second},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Local frontend unavailable", http.StatusBadGateway)
		},
	}
}

func main() {
	listen := flag.String("listen", "0.0.0.0:3443", "HTTPS listener")
	upstream := flag.String("upstream", "http://127.0.0.1:3000", "Local frontend")
	certificate := flag.String("cert", "", "Server certificate")
	key := flag.String("key", "", "Server private key")
	flag.Parse()
	target, err := url.Parse(*upstream)
	if err != nil || target.Scheme != "http" || target.Hostname() != "127.0.0.1" || target.User != nil {
		log.Fatal("upstream must be a loopback HTTP frontend")
	}
	server := &http.Server{
		Addr: *listen, Handler: proxyHandler(target),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	log.Printf("Local HTTPS listening on %s", *listen)
	if err := server.ListenAndServeTLS(*certificate, *key); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
