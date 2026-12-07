package infrastructure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

var netexecANSI = regexp.MustCompile(`\x1b\[[0-9;]*m`)
var netexecLine = regexp.MustCompile(`(?m)^SMB\s+(\S+)\s+(\d+)\s+\S+\s+\[\*\]\s+(.+)$`)

func validNetexecVersion(version string) bool {
	const prefix = "1.5.1+0."
	const commit = "c7dc286ba65daf10402cdc470e531b84e6d3d911"
	version = strings.TrimSpace(version)
	if !strings.HasPrefix(version, prefix) {
		return false
	}
	abbrev := strings.TrimPrefix(version, prefix)
	return len(abbrev) >= 7 && strings.HasPrefix(commit, abbrev)
}

func (s *Scanner) netexec(ctx context.Context) app.Capability {
	dir, err := os.MkdirTemp("", "skyshield-netexec-check-")
	if err != nil {
		return app.Capability{Message: "无法检查 NetExec"}
	}
	defer os.RemoveAll(dir)
	check, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	versionCmd := exec.CommandContext(check, filepath.Join(s.Root, "venvs/netexec/bin/python"), "-I", "-c", `import importlib.metadata; print(importlib.metadata.version("netexec"))`)
	versionCmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	version, err := versionCmd.Output()
	if err != nil || !validNetexecVersion(string(version)) {
		return app.Capability{Message: "NetExec 版本无效，请重新安装固定版本"}
	}
	cmd := exec.CommandContext(check, filepath.Join(s.Root, "venvs/netexec/bin/nxc"), "smb", "--help")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "NXC_PATH=" + filepath.Join(dir, "workspace"), "NO_COLOR=1"}
	out := &limitedLog{}
	cmd.Stdout, cmd.Stderr = out, out
	if err = cmd.Run(); err != nil || !strings.Contains(out.String(), "usage: nxc smb") {
		return app.Capability{Message: "NetExec 不可用，请运行 scripts/install-intranet-tools.py --only netexec"}
	}
	return app.Capability{Ready: true, Version: "1.5.1", Features: []string{"smb_inventory"}}
}

func (s *Scanner) netexecScan(ctx context.Context, project app.Project, scan app.Scan, smbPort int, progress func(string)) (app.ScanOutput, error) {
	caps := s.netexec(ctx)
	out := app.ScanOutput{EngineVersion: "NetExec " + caps.Version}
	if !caps.Ready {
		return out, errors.New(caps.Message)
	}
	var targets []string
	var ports []int
	if json.Unmarshal(scan.Targets, &targets) != nil || json.Unmarshal(scan.Ports, &ports) != nil || len(targets) == 0 || len(targets) > 8 || smbPort < 1 || smbPort > 65535 || smbPort == 139 {
		return out, app.ErrInvalid
	}
	for _, port := range app.NetexecInventoryPorts(smbPort) {
		if !slices.Contains(ports, port) || !slices.Contains(project.PortNumbers(), port) {
			return out, app.ErrInvalid
		}
	}
	for _, target := range targets {
		ip, err := netip.ParseAddr(target)
		if err != nil || !ip.Is4() || !app.ContainsIP(project, ip.String()) {
			return out, app.ErrInvalid
		}
	}
	dir, err := os.MkdirTemp("", "skyshield-netexec-")
	if err != nil {
		return out, err
	}
	defer os.RemoveAll(dir)
	for _, target := range targets {
		progress("NetExec SMB、RPC 与目录端口盘点")
		probe, cancel := context.WithTimeout(ctx, 45*time.Second)
		cmd := exec.CommandContext(probe, filepath.Join(s.Root, "venvs/netexec/bin/nxc"), "smb", target, "--port", strconv.Itoa(smbPort), "--kdcHost", target, "--no-admin-check", "--no-progress", "--timeout", "10", "--smb-timeout", "5", "-t", "1")
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "NXC_PATH=" + filepath.Join(dir, "workspace"), "NO_COLOR=1"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			if err == syscall.ESRCH {
				return os.ErrProcessDone
			}
			return err
		}
		cmd.WaitDelay = 5 * time.Second
		stdout, stderr := &limitedLog{}, &limitedLog{}
		cmd.Stdout, cmd.Stderr = stdout, stderr
		err := cmd.Run()
		cancel()
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		clean := netexecANSI.ReplaceAllString(stdout.String(), "")
		match := netexecLine.FindStringSubmatch(clean)
		if err != nil || len(match) != 4 || match[1] != target || match[2] != strconv.Itoa(smbPort) {
			out.Incomplete = true
			message := strings.TrimSpace(stderr.String())
			if message == "" {
				message = strings.TrimSpace(clean)
			}
			out.Diagnostic += fmt.Sprintf("%s:%d NetExec 未取得有效结果：%s\n", target, smbPort, message)
			continue
		}
		banner := string([]rune(match[3])[:min(len([]rune(match[3])), 2000)])
		details, _ := json.Marshal(map[string]any{"source": "netexec", "service": "smb", "banner": banner, "note": "NetExec 签名判断需结合 Impacket 协商结果复核"})
		out.Observations = append(out.Observations, app.Observation{IP: target, Port: smbPort, Kind: "SERVICE", Status: "NetExec SMB 盘点完成", Details: details, ObservedAt: time.Now().UTC()})
	}
	if out.Incomplete && len(out.Observations) == 0 {
		return out, errors.New("NetExec 未获得有效盘点结果")
	}
	return out, nil
}
