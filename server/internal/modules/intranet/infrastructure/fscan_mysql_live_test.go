package infrastructure

import (
	"encoding/json"
	"net"
	"os"
	"testing"

	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

func TestFscanMySQLDeniedGreetingLocalhostIntegration(t *testing.T) {
	if os.Getenv("SKYSHIELD_INTRANET_TOOLS_DIR") == "" {
		t.Skip("local fscan integration is opt-in")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	message := append([]byte{0xff, 0x6a, 0x04}, []byte("Host 'fixture-client' is not allowed to connect to this MySQL server")...)
	packet := append([]byte{byte(len(message)), 0, 0, 0}, message...)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write(packet)
			_ = conn.Close()
		}
	}()
	out := scanLocalFixture(t, listener.Addr().String(), app.ScanOptions{Services: []string{"netbios"}})
	found := false
	for _, observation := range out.Observations {
		if observation.Kind != "SERVICE" {
			continue
		}
		var details map[string]any
		if json.Unmarshal(observation.Details, &details) != nil {
			t.Fatal("invalid service details")
		}
		if details["service"] == "http" {
			t.Fatal("MySQL ERR packet was misclassified as HTTP")
		}
		if details["service"] == "mysql" && details["detected_by"] == "mysql_error_packet" {
			found = true
		}
	}
	if out.Incomplete || !found {
		t.Fatalf("missing MySQL classification: %+v", out)
	}
}
