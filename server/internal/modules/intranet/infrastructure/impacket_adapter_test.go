package infrastructure

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

func TestImpacketLocalSMBNegotiation(t *testing.T) {
	root := os.Getenv("SKYSHIELD_INTRANET_TOOLS_DIR")
	if root == "" {
		t.Skip("local Impacket integration is opt-in")
	}
	python := filepath.Join(root, "venvs/impacket/bin/python")
	if _, err := os.Stat(python); err != nil {
		t.Skip("Impacket is not installed")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	_ = listener.Close()
	port, _ := strconv.Atoi(portText)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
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
	ports, _ := json.Marshal([]int{port})
	project := app.Project{CIDRs: json.RawMessage(`["127.0.0.1/32"]`), Ports: ports}
	scan := app.Scan{Mode: "assessment", Targets: json.RawMessage(`["127.0.0.1"]`), Ports: ports, Options: json.RawMessage(`{"inventoryTool":"impacket"}`)}
	scanner := Scanner{Root: root}
	out, err := scanner.Scan(ctx, project, scan, func(string) {})
	if err != nil || out.Incomplete || len(out.Observations) != 1 {
		t.Fatalf("SMB negotiation failed: %+v %v", out, err)
	}
	var details map[string]any
	if json.Unmarshal(out.Observations[0].Details, &details) != nil || details["source"] != "impacket" || details["signing_required"] != false {
		t.Fatalf("unexpected SMB evidence: %s", out.Observations[0].Details)
	}
	scan.Targets = json.RawMessage(`["127.0.0.2"]`)
	if _, err = scanner.Scan(ctx, project, scan, func(string) {}); err == nil {
		t.Fatal("out-of-scope target accepted")
	}
}
