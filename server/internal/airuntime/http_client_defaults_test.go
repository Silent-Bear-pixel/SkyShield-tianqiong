package airuntime

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestManagedCurlAndPythonBrowserHeadersOnWire(t *testing.T) {
	dir, environment, err := writeHTTPClientDefaults(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan http.Header, 16)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen <- r.Header.Clone(); _, _ = io.WriteString(w, "ok") }))
	defer server.Close()
	cert := filepath.Join(dir, "fixture-ca.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	const python = `import os,sys,ssl
url, ca, custom = sys.argv[1:]
headers = {'Accept': 'application/json', 'Authorization': 'Bearer fixture'}
if custom: headers['User-Agent'] = custom
client=os.environ['FIXTURE_CLIENT']
if client == 'urllib':
 import urllib.request
 print(urllib.request.urlopen(urllib.request.Request(url, headers=headers), context=ssl.create_default_context(cafile=ca)).read().decode())
elif client == 'requests':
 import requests
 print(requests.get(url, headers=headers, verify=ca, timeout=3).text)
elif client == 'httpx':
 import httpx
 print(httpx.get(url, headers=headers, verify=ssl.create_default_context(cafile=ca), timeout=3).text)
`
	for _, client := range []string{"curl", "urllib", "requests", "httpx"} {
		t.Run(client, func(t *testing.T) {
			binary := os.Getenv("SKYSHIELD_TEST_PYTHON")
			if binary == "" {
				binary = "python3"
			}
			if client == "curl" {
				binary = "curl"
			}
			if _, err := exec.LookPath(binary); err != nil {
				t.Skip("fixture client unavailable")
			}
			if client == "requests" || client == "httpx" {
				if err := exec.Command(binary, "-c", "import "+client).Run(); err != nil {
					t.Skip("optional Python HTTP library is not installed")
				}
			}
			for _, custom := range []string{"", "explicit-fixture-agent"} {
				args := []string{"-c", python, server.URL, cert, custom}
				if client == "curl" {
					args = []string{"--silent", "--show-error", "--cacert", cert, "-H", "Accept: application/json", "-H", "Authorization: Bearer fixture", server.URL}
					if custom != "" {
						args = append(args, "-A", custom)
					}
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				command := exec.CommandContext(ctx, binary, args...)
				// Only task-specific environment values; host proxy settings do not
				// participate in local TLS fixture verification.
				command.Env = append([]string{"PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8", "FIXTURE_CLIENT=" + client}, environment...)
				output, err := command.CombinedOutput()
				cancel()
				if err != nil {
					t.Fatalf("client: %v: %s", err, output)
				}
				var header http.Header
				select {
				case header = <-seen:
				case <-time.After(time.Second):
					t.Fatal("client did not reach fixture")
				}
				if custom == "" && !strings.HasPrefix(header.Get("User-Agent"), "Mozilla/5.0") {
					t.Fatalf("script UA reached server: %q", header.Get("User-Agent"))
				}
				if custom != "" && header.Get("User-Agent") != custom {
					t.Fatal("explicit UA overwritten")
				}
				if header.Get("Accept") != "application/json" || header.Get("Authorization") != "Bearer fixture" {
					t.Fatal("application headers changed")
				}
			}
		})
	}
}
