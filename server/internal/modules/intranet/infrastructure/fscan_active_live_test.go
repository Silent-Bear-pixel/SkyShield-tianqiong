package infrastructure

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

func scanLocalFixture(t *testing.T, address string, options app.ScanOptions) app.ScanOutput {
	t.Helper()
	root := os.Getenv("SKYSHIELD_INTRANET_TOOLS_DIR")
	if root == "" {
		t.Skip("local fscan integration is opt-in")
	}
	host, portText, e := net.SplitHostPort(address)
	if e != nil || host != "127.0.0.1" {
		t.Fatal("fixture must be loopback", e)
	}
	port, _ := strconv.Atoi(portText)
	ports, _ := json.Marshal([]int{port})
	opts, _ := json.Marshal(options)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	scanner := Scanner{Root: root}
	out, e := scanner.Scan(ctx, app.Project{CIDRs: json.RawMessage(`["127.0.0.1/32"]`)}, app.Scan{Mode: "assessment", Targets: json.RawMessage(`["127.0.0.1"]`), Ports: ports, Options: opts}, func(string) {})
	if e != nil {
		t.Fatalf("fixture scan failed: %v %s", e, out.Diagnostic)
	}
	return out
}

func TestFscanWebPOCLocalhostIntegration(t *testing.T) {
	if os.Getenv("SKYSHIELD_INTRANET_TOOLS_DIR") == "" {
		t.Skip("local fscan integration is opt-in")
	}
	var pocHits, outsideHits atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outsideHits.Add(1); w.WriteHeader(200) }))
	defer outside.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/actuator/heapdump" {
			pocHits.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(200)
			return
		}
		http.Redirect(w, r, outside.URL, http.StatusFound)
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	for _, enabled := range []bool{false, true} {
		o := app.ScanOptions{Services: []string{"netbios"}, WebPOC: enabled}
		if enabled {
			o.POCFilter = "spring-actuator-heapdump-file"
			o.Reason = "验证本机模拟 Spring 服务"
		}
		out := scanLocalFixture(t, u.Host, o)
		if out.Incomplete {
			t.Fatal(out.Diagnostic)
		}
		found := false
		for _, item := range out.Observations {
			found = found || item.Kind == "VULN" && strings.Contains(string(item.Details), "spring-actuator-heapdump-file")
		}
		if found != enabled || (pocHits.Load() > 0) != enabled {
			t.Fatalf("PoC selection did not control execution: enabled=%v hits=%d observations=%+v", enabled, pocHits.Load(), out.Observations)
		}
	}
	if outsideHits.Load() != 0 {
		t.Fatal("scanner followed redirect outside selected ports")
	}
}

type redisFixture struct {
	mu            sync.Mutex
	password      bool
	failSave      bool
	dir, filename string
	keys          map[string]string
	auth, saves   int
}

func (f *redisFixture) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReaderSize(conn, 65536)
	authed := !f.password
	for {
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		args, e := fixtureRedisCommand(r)
		if e != nil || len(args) == 0 {
			return
		}
		f.mu.Lock()
		response := "+OK\r\n"
		switch command := strings.ToUpper(args[0]); {
		case command == "AUTH":
			f.auth++
			authed = args[len(args)-1] == "123456"
			if !authed {
				response = "-WRONGPASS invalid password\r\n"
			}
		case !authed:
			response = "-NOAUTH Authentication required\r\n"
		case command == "PING":
			response = "+PONG\r\n"
		case command == "INFO":
			response = "$20\r\nredis_version:6.0.0\r\n\r\n"
		case command == "CONFIG" && len(args) == 3 && strings.EqualFold(args[1], "GET"):
			value := f.dir
			if args[2] == "dbfilename" {
				value = f.filename
			}
			response = fmt.Sprintf("*2\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n", len(args[2]), args[2], len(value), value)
		case command == "CONFIG" && len(args) == 4 && strings.EqualFold(args[1], "SET"):
			if args[2] == "dir" {
				f.dir = args[3]
			} else if args[2] == "dbfilename" {
				f.filename = args[3]
			} else {
				response = "-ERR unknown config\r\n"
			}
		case command == "SET" && len(args) == 3:
			f.keys[args[1]] = args[2]
		case command == "DEL" && len(args) == 2:
			delete(f.keys, args[1])
			response = ":1\r\n"
		case command == "SAVE":
			if f.failSave {
				response = "-ERR fixture rejects SAVE\r\n"
			} else {
				f.saves++
			}
		default:
			response = "-ERR unknown command\r\n"
		}
		f.mu.Unlock()
		if _, e = io.WriteString(conn, response); e != nil {
			return
		}
	}
}

func fixtureRedisCommand(r *bufio.Reader) ([]string, error) {
	line, e := r.ReadSlice('\n')
	if e != nil {
		return nil, e
	}
	text := strings.TrimSpace(string(line))
	if !strings.HasPrefix(text, "*") {
		return strings.Fields(text), nil
	}
	n, e := strconv.Atoi(text[1:])
	if e != nil || n < 1 || n > 16 {
		return nil, fmt.Errorf("invalid fixture command")
	}
	out := []string{}
	for i := 0; i < n; i++ {
		line, e = r.ReadSlice('\n')
		if e != nil || len(line) < 4 || line[0] != '$' {
			return nil, fmt.Errorf("invalid fixture bulk")
		}
		size, e := strconv.Atoi(strings.TrimSpace(string(line[1:])))
		if e != nil || size < 0 || size > 8192 {
			return nil, fmt.Errorf("invalid fixture bulk length")
		}
		value := make([]byte, size+2)
		if _, e = io.ReadFull(r, value); e != nil {
			return nil, e
		}
		out = append(out, string(value[:size]))
	}
	return out, nil
}

func TestFscanRedisCapabilitiesLocalhostIntegration(t *testing.T) {
	if os.Getenv("SKYSHIELD_INTRANET_TOOLS_DIR") == "" {
		t.Skip("local fscan integration is opt-in")
	}
	for _, c := range []struct {
		name                         string
		password, brute, write, fail bool
	}{
		{"no_brute", true, false, false, false}, {"brute_only", true, true, false, false},
		{"write_only", false, false, true, false}, {"write_failure", false, false, true, true},
		{"brute_and_write", true, true, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fixture := &redisFixture{password: c.password, failSave: c.fail, dir: "/tmp/original-fixture", filename: "original.rdb", keys: map[string]string{"x": "existing user data"}}
			listener, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			go func() {
				for {
					conn, e := listener.Accept()
					if e != nil {
						return
					}
					go fixture.serve(conn)
				}
			}()
			o := app.ScanOptions{Services: []string{"redis"}, BruteForce: c.brute, Reason: "本机协议模拟验证"}
			if c.write {
				o.RedisExploit = &app.RedisExploitOptions{WritePath: "/tmp/skyshield-fixture.rdb", WriteContent: "fixture marker"}
			}
			out := scanLocalFixture(t, listener.Addr().String(), o)
			if out.Incomplete != c.fail {
				t.Fatalf("incorrect completion: %v %s", out.Incomplete, out.Diagnostic)
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if (fixture.auth > 0) != c.brute {
				t.Fatalf("brute option ignored: auth=%d", fixture.auth)
			}
			if fixture.saves != 0 && !c.write || c.write && !c.fail && fixture.saves != 1 {
				t.Fatalf("unexpected file writes: %d", fixture.saves)
			}
			if fixture.dir != "/tmp/original-fixture" || fixture.filename != "original.rdb" || len(fixture.keys) != 1 || fixture.keys["x"] != "existing user data" {
				t.Fatalf("config/keys not restored: %+v", fixture)
			}
			writeSeen, weakSeen := false, false
			for _, item := range out.Observations {
				var d map[string]any
				_ = json.Unmarshal(item.Details, &d)
				weakSeen = weakSeen || item.Kind == "VULN" && d["type"] == "weak_credential"
				if d["operation"] == "redis_file_write" {
					writeSeen = true
					if (d["success"] == true) == c.fail || d["config_restored"] != true || d["temporary_key_removed"] != true {
						t.Fatalf("incorrect operation evidence: %v", d)
					}
					if c.fail && item.Kind == "VULN" {
						t.Fatal("failed write reported as vulnerability")
					}
				}
			}
			if writeSeen != c.write || weakSeen != c.brute {
				t.Fatalf("missing capability evidence: write=%v weak=%v rows=%+v", writeSeen, weakSeen, out.Observations)
			}
		})
	}
}
