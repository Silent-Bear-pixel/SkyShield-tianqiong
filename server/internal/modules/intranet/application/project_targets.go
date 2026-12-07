package application

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	contractresults "github.com/yyhuni/lunafox/contracts/results"
)

func normalizeTargetInputs(values []string) ([]string, error) {
	var targets []string
	seen := make(map[string]bool)
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		_, addressErr := netip.ParseAddr(value)
		_, prefixErr := netip.ParsePrefix(value)
		if addressErr != nil && prefixErr != nil {
			name, valid := contractresults.NormalizeSubdomainDNSName(value)
			if !valid {
				return nil, fmt.Errorf("%w：无效 IP、CIDR 或域名 %q", ErrInvalid, value)
			}
			value = name
		} else if _, err := NormalizeNetworks([]string{value}); err != nil {
			return nil, err
		}
		if !seen[value] {
			seen[value] = true
			targets = append(targets, value)
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w：至少需要一个 IP、CIDR 或域名", ErrInvalid)
	}
	return targets, nil
}

func (f *Facade) resolveTargetInputs(ctx context.Context, targets []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var networks []string
	for _, target := range targets {
		if literal, err := NormalizeNetworks([]string{target}); err == nil {
			networks = append(networks, literal...)
			continue
		}
		if f.LookupNetIP == nil {
			return nil, fmt.Errorf("%w：域名解析服务不可用", ErrUnavailable)
		}
		addresses, err := f.LookupNetIP(ctx, "ip", target)
		if err != nil || len(addresses) == 0 {
			return nil, fmt.Errorf("%w：域名 %s 解析失败，请检查域名和服务端 DNS 配置", ErrInvalid, target)
		}
		for _, address := range addresses {
			address = address.Unmap()
			networks = append(networks, netip.PrefixFrom(address, address.BitLen()).String())
		}
	}
	slices.Sort(networks)
	networks = slices.Compact(networks)
	return NormalizeNetworks(networks)
}
