package infrastructure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

func (s *Scanner) impacketCommand(ctx context.Context, args ...string) *exec.Cmd {
	python := filepath.Join(s.Root, "venvs", "impacket", "bin", "python")
	script := filepath.Join(s.Root, "impacket-inventory.py")
	cmd := exec.CommandContext(ctx, python, append([]string{"-I", script}, args...)...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

func (s *Scanner) impacket(ctx context.Context) app.Capability {
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := s.impacketCommand(check, "--check")
	out := &limitedLog{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		return app.Capability{Message: "Impacket 不可用，请运行 scripts/install-intranet-tools.py --only impacket"}
	}
	var result struct{ Version string }
	if json.Unmarshal(out.Bytes(), &result) != nil || result.Version != "0.13.1" {
		return app.Capability{Message: "Impacket 版本无效，请重新安装"}
	}
	return app.Capability{Ready: true, Version: result.Version, Features: []string{"smb_negotiation"}}
}

func (s *Scanner) impacketScan(ctx context.Context, project app.Project, scan app.Scan, progress func(string)) (app.ScanOutput, error) {
	caps := s.impacket(ctx)
	out := app.ScanOutput{EngineVersion: "Impacket " + caps.Version}
	if !caps.Ready {
		return out, errors.New(caps.Message)
	}
	var targets []string
	var ports []int
	if json.Unmarshal(scan.Targets, &targets) != nil || json.Unmarshal(scan.Ports, &ports) != nil || len(targets) == 0 || len(targets) > 32 || len(ports) != 1 || ports[0] == 139 || ports[0] < 1 || ports[0] > 65535 {
		return out, app.ErrInvalid
	}
	allowed := false
	for _, port := range project.PortNumbers() {
		allowed = allowed || port == ports[0]
	}
	if !allowed {
		return out, app.ErrInvalid
	}
	for _, target := range targets {
		ip, err := netip.ParseAddr(target)
		if err != nil || ip.Is4In6() || !app.ContainsIP(project, ip.String()) {
			return out, app.ErrInvalid
		}
	}
	for _, target := range targets {
		progress("Impacket SMB 协议协商")
		probe, cancel := context.WithTimeout(ctx, 12*time.Second)
		cmd := s.impacketCommand(probe, "--host", target, "--port", fmt.Sprint(ports[0]))
		stdout, stderr := &limitedLog{}, &limitedLog{}
		cmd.Stdout, cmd.Stderr = stdout, stderr
		err := cmd.Run()
		cancel()
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		var result struct {
			IP              string `json:"ip"`
			Port            int    `json:"port"`
			Dialect         string `json:"dialect"`
			SigningRequired *bool  `json:"signing_required"`
			Version         string `json:"version"`
		}
		if err != nil || json.Unmarshal(stdout.Bytes(), &result) != nil || result.IP != target || result.Port != ports[0] || result.SigningRequired == nil || result.Dialect == "" || result.Version != caps.Version {
			out.Incomplete = true
			out.Diagnostic += fmt.Sprintf("%s:%d SMB 协商失败：%s\n", target, ports[0], strings.TrimSpace(stderr.String()))
			continue
		}
		details, _ := json.Marshal(map[string]any{"source": "impacket", "service": "smb", "dialect": result.Dialect, "signing_required": *result.SigningRequired})
		out.Observations = append(out.Observations, app.Observation{IP: target, Port: ports[0], Kind: "SERVICE", Status: "SMB 协议协商成功", Details: details, ObservedAt: time.Now().UTC()})
	}
	if out.Incomplete && len(out.Observations) == 0 {
		return out, errors.New("SMB 协商未获得有效结果")
	}
	return out, nil
}
