package infrastructure

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

func TestValidNetexecVersion(t *testing.T) {
	for version, want := range map[string]bool{
		"1.5.1+0.c7dc286":  true,
		"1.5.1+0.c7dc286b": true,
		"1.5.1+0.c7dc286ba65daf10402cdc470e531b84e6d3d911\n": true,
		"1.5.1+0.c7dc28":   false,
		"1.5.1+0.c7dc286c": false,
		"1.5.2+0.c7dc286":  false,
	} {
		if got := validNetexecVersion(version); got != want {
			t.Errorf("validNetexecVersion(%q) = %v, want %v", version, got, want)
		}
	}
}

func TestNetexecLocalSMBInventory(t *testing.T) {
	root := os.Getenv("SKYSHIELD_INTRANET_TOOLS_DIR")
	if root == "" {
		t.Skip("local NetExec integration is opt-in")
	}
	python := filepath.Join(root, "venvs/impacket/bin/python")
	if _, err := os.Stat(filepath.Join(root, "venvs/netexec/bin/nxc")); err != nil {
		t.Skip("NetExec is not installed")
	}
	// The original NetExec checks other local ports. Avoid contacting any real
	// local service; skip if one of those fixture ports is already in use.
	output, err := exec.Command("ss", "-H", "-ltn").Output()
	if err != nil {
		t.Skip("cannot verify local fixture ports")
	}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		_, text, e := net.SplitHostPort(fields[3])
		port, _ := strconv.Atoi(text)
		if e == nil && slices.Contains(app.NetexecInventoryPorts(445), port) {
			t.Skip("an auxiliary fixture port is occupied")
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	_ = listener.Close()
	port, _ := strconv.Atoi(portText)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	server := exec.CommandContext(ctx, python, "-c", `import sys; from impacket.smbserver import SimpleSMBServer; s=SimpleSMBServer(listenAddress="127.0.0.1",listenPort=int(sys.argv[1])); s.setSMB2Support(True); s.start()`, portText)
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
	ready := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		conn, e := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", portText), 100*time.Millisecond)
		if e == nil {
			_ = conn.Close()
			ready = true
			break
		}
	}
	if !ready {
		t.Fatal("SMB fixture did not start")
	}
	ports, _ := json.Marshal(app.NetexecInventoryPorts(port))
	project := app.Project{CIDRs: json.RawMessage(`["127.0.0.1/32"]`), Ports: ports}
	opts, _ := json.Marshal(app.ScanOptions{InventoryTool: "netexec", InventoryPort: port})
	scan := app.Scan{Mode: "assessment", Targets: json.RawMessage(`["127.0.0.1"]`), Ports: ports, Options: opts}
	scanner := Scanner{Root: root}
	out, err := scanner.Scan(ctx, project, scan, func(string) {})
	if err != nil || out.Incomplete || len(out.Observations) != 1 {
		t.Fatalf("NetExec fixture failed: %+v %v", out, err)
	}
	var details map[string]any
	if json.Unmarshal(out.Observations[0].Details, &details) != nil || details["source"] != "netexec" {
		t.Fatalf("unexpected NetExec evidence: %s", out.Observations[0].Details)
	}
	scan.Ports, _ = json.Marshal([]int{port})
	if _, err = scanner.Scan(ctx, project, scan, func(string) {}); err == nil {
		t.Fatal("NetExec accepted a scan without its auxiliary ports")
	}
}
