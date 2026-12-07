package tool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestWebFetchManagedProxyNeverFallsBackToDirect(t *testing.T) {
	var directRequests atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directRequests.Add(1)
		_, _ = w.Write([]byte("must not connect directly"))
	}))
	defer target.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer broken.Close()
	input, _ := json.Marshal(map[string]string{"url": target.URL})
	_, _ = NewWebFetch(WebFetchConfig{Proxy: broken.URL, RequireProxy: true}).Call(context.Background(), input, &ToolContext{})
	if directRequests.Load() != 0 {
		t.Fatal("managed WebFetch bypassed its proxy")
	}
}
