package infrastructure

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

func TestFscanFullPortRangeUsesFile(t *testing.T) {
	root := t.TempDir()
	stub := []byte(`#!/bin/sh
set -eu
while [ "$#" -gt 0 ]; do
  case "$1" in
    -hf) targets_file=$2; shift ;;
    -pf) ports_file=$2; shift ;;
    -p) exit 2 ;;
    -o) output=$2; shift ;;
  esac
  shift
done
cp "$ports_file" "${0%/*}/captured-ports.txt"
cat "$targets_file" >> "${0%/*}/captured-targets.txt"
printf '\n' >> "${0%/*}/captured-targets.txt"
printf '{"scan_time":"2026-01-01T00:00:00Z"}\n' > "$output"
`)
	if err := os.WriteFile(filepath.Join(root, "fscan"), stub, 0700); err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(map[string]string{
		"commit": "477d81b0083a4b88fb99e4f8eb6fbab538bc8881",
		"sha256": fmt.Sprintf("%x", sha256.Sum256(stub)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "fscan.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	ports := make([]int, 65535)
	for i := range ports {
		ports[i] = i + 1
	}
	encodedPorts, err := json.Marshal(ports)
	if err != nil {
		t.Fatal(err)
	}
	scanner := Scanner{Root: root}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := scanner.Scan(ctx, app.Project{CIDRs: json.RawMessage(`["192.0.2.1/32"]`)},
		app.Scan{Mode: "discovery", Targets: json.RawMessage(`["192.0.2.1"]`), Ports: encodedPorts}, func(string) {})
	if err != nil || out.Incomplete {
		t.Fatalf("full port scope could not reach the scanner: %v %s", err, out.Diagnostic)
	}
	captured, err := os.ReadFile(filepath.Join(root, "captured-ports.txt"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(captured))
	if len(lines) != len(ports) {
		t.Fatalf("scanner received %d ports, want %d", len(lines), len(ports))
	}
	for i, value := range lines {
		if value != strconv.Itoa(ports[i]) {
			t.Fatalf("scanner received wrong port at index %d: %s", i, value)
		}
	}
	if err := os.Remove(filepath.Join(root, "captured-targets.txt")); err != nil {
		t.Fatal(err)
	}
	out, err = scanner.Scan(ctx, app.Project{CIDRs: json.RawMessage(`["198.18.0.0/19"]`)},
		app.Scan{Mode: "discovery", Targets: json.RawMessage(`["198.18.0.0/19"]`), Ports: encodedPorts}, func(string) {})
	if err != nil || out.Incomplete {
		t.Fatalf("large CIDR could not reach the scanner: %v %s", err, out.Diagnostic)
	}
	captured, err = os.ReadFile(filepath.Join(root, "captured-targets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	lines = strings.Fields(string(captured))
	seen := make(map[string]bool)
	for _, target := range lines {
		seen[target] = true
	}
	if len(lines) != 8192 || len(seen) != 8192 || !seen["198.18.0.0"] || !seen["198.18.31.255"] {
		t.Fatal("batched execution lost or duplicated targets")
	}
}

func TestFscanPartialResultsRemainScoped(t *testing.T) {
	raw := []byte(`{"time":"2026-01-01T00:00:00Z","type":"PORT","target":"127.0.0.1:8080","status":"open","details":{"port":8080}}` + "\n" + `{"type":"PORT","target":"10.0.0.1","details":{"port":22}}` + "\n" + `{broken`)
	rows, e := parseFscan(raw, []string{"127.0.0.1"}, []int{8080}, false)
	if e == nil || len(rows) != 1 || rows[0].IP != "127.0.0.1" {
		t.Fatalf("partial parse lost evidence or accepted foreign target: %v %v", rows, e)
	}
}
func TestFscanLocalhostIntegration(t *testing.T) {
	root := os.Getenv("SKYSHIELD_INTRANET_TOOLS_DIR")
	if root == "" {
		t.Skip("local fscan integration is opt-in")
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(time.Second))
				fmt.Fprint(c, "SSH-2.0-SkyShieldFixture\r\n")
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	n, _ := strconv.Atoi(port)
	targets, _ := json.Marshal([]string{"127.0.0.1"})
	ports, _ := json.Marshal([]int{n})
	s := Scanner{Root: root}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	out, e := s.Scan(ctx, app.Project{CIDRs: json.RawMessage(`["127.0.0.1/32"]`)}, app.Scan{Mode: "discovery", Targets: targets, Ports: ports}, func(string) {})
	if e != nil || out.Incomplete {
		t.Fatalf("local scan failed: %v %s", e, out.Diagnostic)
	}
	found := false
	for _, o := range out.Observations {
		if o.IP != "127.0.0.1" || o.Port != 0 && o.Port != n {
			t.Fatalf("unexpected target %v", o)
		}
		found = found || o.Port == n
	}
	if !found {
		t.Fatalf("open localhost fixture not found: %+v", out)
	}
}
