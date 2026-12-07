package application

import (
	"encoding/json"
	"testing"
)

func TestScanOptionsAreIndependentAndStrict(t *testing.T) {
	if _, err := NormalizeScanOptions("assessment", ScanOptions{InventoryTool: "impacket"}); err != nil {
		t.Fatal(err)
	}
	if _, err := NormalizeScanOptions("assessment", ScanOptions{InventoryTool: "netexec", InventoryPort: 445}); err != nil {
		t.Fatal(err)
	}
	if _, err := NormalizeScanOptions("assessment", ScanOptions{InventoryTool: "netexec", InventoryPort: 139}); err == nil {
		t.Fatal("NetExec accepted NetBIOS port")
	}
	if _, err := NormalizeScanOptions("assessment", ScanOptions{InventoryPort: 445}); err == nil {
		t.Fatal("accepted inventory port without a tool")
	}
	for _, o := range []ScanOptions{{InventoryTool: "impacket", BruteForce: true}, {InventoryTool: "impacket", Services: []string{"smb"}}, {InventoryTool: "other"}} {
		if _, err := NormalizeScanOptions("assessment", o); err == nil {
			t.Fatal("accepted incompatible inventory options")
		}
	}
	if _, err := NormalizeScanOptions("discovery", ScanOptions{InventoryTool: "impacket"}); err == nil {
		t.Fatal("accepted inventory tool for discovery")
	}
	for _, raw := range []string{
		`{"bruteForce":true,"services":["redis"],"reason":"验证弱口令"}`,
		`{"webPoc":true,"pocFilter":"spring,gitlab","reason":"验证已识别组件"}`,
		`{"redisExploit":{"writePath":"/tmp/skyshield-fixture.rdb","writeContent":"fixture"},"reason":"验证文件写入"}`,
	} {
		var options ScanOptions
		if e := json.Unmarshal([]byte(raw), &options); e != nil {
			t.Fatal(e)
		}
		if _, e := NormalizeScanOptions("assessment", options); e != nil {
			t.Fatal(e)
		}
		for _, mode := range []string{"discovery", "bloodhound"} {
			if _, e := NormalizeScanOptions(mode, options); e == nil {
				t.Fatalf("%s accepted assessment options", mode)
			}
		}
	}
	for _, raw := range []string{
		`{"bruteForce":true}`, `{"bruteForce":true,"services":["netbios"],"reason":"test"}`,
		`{"services":["-m all"]}`, `{"webPoc":true,"pocFilter":"../custom.yml","reason":"test"}`,
		`{"webPoc":true,"pocFilter":"spring,","reason":"test"}`, `{"pocFilter":"spring"}`,
		`{"redisExploit":{},"reason":"test"}`,
		`{"redisExploit":{"writePath":"/tmp/../x","writeContent":"test"},"reason":"test"}`,
		`{"redisExploit":{"writePath":"/tmp/x","writeContent":""},"reason":"test"}`,
		`{"bruteForce":"true"}`, `{"command":"whoami"}`,
		`{"redisExploit":{"writePath":"/tmp/x","writeContent":"test","shell":"test"},"reason":"test"}`,
	} {
		var options ScanOptions
		if e := json.Unmarshal([]byte(raw), &options); e != nil {
			continue
		}
		if _, e := NormalizeScanOptions("assessment", options); e == nil {
			t.Fatalf("accepted invalid options %s", raw)
		}
	}
}
