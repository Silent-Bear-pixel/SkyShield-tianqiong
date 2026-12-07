package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestHTTPSProxyUploadRangeAndForwarding(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Proto") != "https" || r.Header.Get("X-Forwarded-Host") != "platform.example:3443" || strings.Contains(r.Header.Get("X-Forwarded-For"), "spoofed") {
			t.Errorf("forwarding headers: %v", r.Header)
		}
		if r.Method == "PUT" {
			data, _ := io.ReadAll(r.Body)
			if len(data) != 2*1024*1024 || r.Header.Get("Authorization") != "Bearer fixture" {
				t.Errorf("upload changed: %d", len(data))
			}
			w.WriteHeader(http.StatusCreated)
			return
		}
		if r.Header.Get("Range") != "bytes=0-3" || r.Header.Get("Cookie") != "media=fixture" {
			t.Error("playback headers lost")
		}
		w.Header().Set("Content-Range", "bytes 0-3/8")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(w, "webm")
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	edge := httptest.NewTLSServer(proxyHandler(target))
	defer edge.Close()
	for _, method := range []string{"PUT", "GET"} {
		req, _ := http.NewRequest(method, edge.URL+"/fixture/attachment", strings.NewReader(strings.Repeat("x", 2*1024*1024)))
		req.Host = "platform.example:3443"
		req.Header.Set("X-Forwarded-For", "spoofed")
		req.Header.Set("Authorization", "Bearer fixture")
		req.Header.Set("Range", "bytes=0-3")
		req.Header.Set("Cookie", "media=fixture")
		resp, err := edge.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if method == "PUT" && resp.StatusCode != http.StatusCreated {
			t.Fatal(resp.Status)
		}
		if method == "GET" && (resp.StatusCode != http.StatusPartialContent || resp.Header.Get("Content-Range") != "bytes 0-3/8" || string(body) != "webm") {
			t.Fatalf("playback changed: %v %q", resp.Status, body)
		}
	}
}

func TestProxyStreamsWithoutWaitingForEnd(t *testing.T) {
	finish := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-finish:
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	edge := httptest.NewServer(proxyHandler(target))
	defer edge.Close()
	defer close(finish)
	resp, err := edge.Client().Get(edge.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data := make([]byte, len("data: first\n\n"))
	if _, err = io.ReadFull(resp.Body, data); err != nil || string(data) != "data: first\n\n" {
		t.Fatalf("SSE not streamed: %q %v", data, err)
	}
}
