package lib

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strconv"
)

// Check each HTTP request, including explicit redirects in fingerprint code and
// PoC-driven absolute URLs, before DNS resolution or connection establishment.
type skyshieldTransport struct {
	next http.RoundTripper
	hosts map[string]bool
	ports map[int]bool
}

func (t *skyshieldTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ip, e := netip.ParseAddr(req.URL.Hostname())
	port := 0
	switch req.URL.Scheme {
	case "http": port = 80
	case "https": port = 443
	default: return nil, fmt.Errorf("unsupported scan protocol")
	}
	if req.URL.Port() != "" { port, _ = strconv.Atoi(req.URL.Port()) }
	if e != nil || !t.hosts[ip.String()] || !t.ports[port] || req.URL.User != nil {
		return nil, fmt.Errorf("HTTP destination outside selected scan targets/ports")
	}
	return t.next.RoundTrip(req)
}

func skyshieldScopeHTTP() error {
	file := os.Getenv("SKYSHIELD_SCAN_SCOPE_FILE")
	if file == "" { return nil }
	data, e := os.ReadFile(file)
	if e != nil { return e }
	var scope struct { Targets []string; Ports []int }
	if json.Unmarshal(data, &scope) != nil || len(scope.Targets) == 0 || len(scope.Ports) == 0 { return fmt.Errorf("invalid HTTP scan scope") }
	hosts, ports := map[string]bool{}, map[int]bool{}
	for _, h := range scope.Targets { hosts[h] = true }
	for _, p := range scope.Ports { ports[p] = true }
	for _, client := range []*http.Client{Client, ClientNoRedirect, ClientGM, ClientNoRedirectGM} {
		if client == nil || client.Transport == nil { return fmt.Errorf("HTTP scan client unavailable") }
		client.Transport = &skyshieldTransport{next: client.Transport, hosts: hosts, ports: ports}
	}
	return nil
}
