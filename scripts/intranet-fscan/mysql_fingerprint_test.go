package core

import "testing"

func TestSkyshieldMySQLFingerprint(t *testing.T) {
	packet := func(payload []byte) []byte {
		return append([]byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), 0}, payload...)
	}
	denied := packet(append([]byte{0xff, 0x6a, 0x04}, []byte("Host 'fixture-client' is not allowed to connect to this MySQL server")...))
	greeting := append([]byte("\x0a8.0.36\x00"), []byte{1, 0, 0, 0, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 0, 0xff, 0xff}...)
	for _, port := range []int{3306, 13306} {
		for _, response := range [][]byte{denied, packet(greeting)} {
			info := &Info{Port: port}
			info.GetInfo(response, &Probe{})
			if !info.Found || info.Result.Service.Name != "mysql" || info.Result.Service.Extras["vendor_product"] != "MySQL" {
				t.Fatalf("MySQL response not recognized on port %d: %+v", port, info.Result)
			}
		}
	}
	for _, response := range [][]byte{
		[]byte("HTTP/1.1 403 Forbidden\r\n\r\nHost 'client' is not allowed to connect to this MySQL server"),
		[]byte("HTTP/1.1 200 OK\r\n\r\nmysql_native_password caching_sha2_password"),
		denied[:len(denied)-1],
		packet([]byte("\x0a8.0.36\x00")),
	} {
		info := &Info{Port: 3306}
		if info.skyshieldIdentifyMySQL(response) {
			t.Fatalf("invalid/HTTP response treated as MySQL: %q", response)
		}
	}
	web := &ServiceInfo{Name: "http", Banner: "HTTP/1.1 200 OK\r\n\r\nmysql_native_password"}
	correctServiceByBanner(web)
	if web.Name != "http" {
		t.Fatal("HTTP response body overrode the protocol")
	}
}
