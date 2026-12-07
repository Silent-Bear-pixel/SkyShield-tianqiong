package httpclient

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBrowserDefaultsOnWirePreserveExplicitHeaders(t *testing.T) {
	seen := make(chan http.Header, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen <- r.Header.Clone(); _, _ = io.WriteString(w, "ok") }))
	defer server.Close()
	client := server.Client()
	client.Transport = WithBrowserHeaders(client.Transport)
	for _, custom := range []string{"", "custom-audit-client"} {
		req, _ := http.NewRequest(http.MethodGet, server.URL, nil)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer fixture")
		if custom != "" {
			req.Header.Set("user-agent", custom)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		header := <-seen
		if header.Get("Accept") != "application/json" || header.Get("Authorization") != "Bearer fixture" {
			t.Fatalf("overwrote application headers: %v", header)
		}
		if custom == "" {
			if !strings.HasPrefix(header.Get("User-Agent"), "Mozilla/5.0") || req.UserAgent() != "" {
				t.Fatal("missing browser default or mutated caller request")
			}
		} else if header.Get("User-Agent") != custom {
			t.Fatal("overwrote explicit UA")
		}
	}
}

func TestBrowserProfilesAndCommandOverride(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		seen[RandomUserAgent()] = true
	}
	if len(seen) < 2 {
		t.Fatal("browser profile is not randomized")
	}
	for ua := range seen {
		if !strings.HasPrefix(ua, "Mozilla/5.0") {
			t.Fatal("non-browser profile")
		}
	}
	input := []string{"Authorization: fixture", "uSeR-aGeNt: explicit"}
	got := CommandHeaders(input)
	if len(got) != 2 || got[1] != input[1] {
		t.Fatal("command UA override was lost")
	}
	if len(CommandHeaders([]string{"Accept: text/event-stream"})) != 2 {
		t.Fatal("missing default command UA")
	}
	if got := DefaultHeaders(http.Header{"User-Agent": {""}}); got.Get("User-Agent") != "" {
		t.Fatal("explicit omission must be preserved")
	}
}
