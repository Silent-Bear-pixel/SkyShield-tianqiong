package infrastructure

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestResponseFailuresKeepBytesWithoutResending(t *testing.T) {
	for _, test := range []struct {
		name, wire, code string
		status           int
	}{
		{"empty_close", "", "empty_response", 0},
		{"partial_headers", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n", "incomplete_response", 0},
		{"partial_body", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc", "incomplete_response", 200},
		{"invalid_status", "not an HTTP response\r\n\r\n", "invalid_response", 0},
		{"invalid_chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n", "invalid_response", 200},
		{"complete", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", "", 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != "12345678" {
					t.Error("replay changed the request body")
				}
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				_, _ = io.WriteString(conn, test.wire)
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			p := prepared(t, server.URL, "POST /fixture HTTP/1.1\r\nHost: audit-api.example.test\r\nContent-Length: 8\r\nConnection: keep-alive\r\n\r\n12345678", true)
			result := (&RawTransport{}).Send(ctx, p, nil)
			if !result.Sent || result.ErrorCode != test.code || result.StatusCode != test.status || calls.Load() != 1 {
				t.Fatalf("incorrect failure or repeated POST: result=%+v calls=%d", result, calls.Load())
			}
			if result.ByteCount != len(test.wire) || result.ResponseRaw != test.wire || !bytes.Equal(result.ResponseBytes, []byte(test.wire)) {
				t.Fatalf("received bytes were not retained: %+v", result)
			}
		})
	}
}
