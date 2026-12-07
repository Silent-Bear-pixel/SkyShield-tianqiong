package application

import (
	"context"
	"fmt"
	"iter"
	"math/big"
	"net/netip"
	"slices"
)

// TargetBatchSize bounds execution buffers, while a scan may process any number of batches.
const TargetBatchSize = 4096

type TargetScope struct {
	prefixes map[netip.Prefix]bool
}

func NewTargetScope(targets []string) (*TargetScope, error) {
	networks, err := NormalizeNetworks(targets)
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(networks))
	for _, network := range networks {
		prefixes = append(prefixes, netip.MustParsePrefix(network))
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int { return a.Bits() - b.Bits() })
	scope := &TargetScope{prefixes: make(map[netip.Prefix]bool)}
	for _, prefix := range prefixes {
		if scope.ContainsPrefix(prefix) {
			continue
		}
		scope.prefixes[prefix] = true
		for prefix.Bits() > 0 {
			address := prefix.Addr().As16()
			bit := 128 - prefix.Addr().BitLen() + prefix.Bits() - 1
			address[bit/8] ^= 1 << (7 - bit%8)
			siblingAddress := netip.AddrFrom16(address)
			if prefix.Addr().Is4() {
				siblingAddress = siblingAddress.Unmap()
			}
			sibling := netip.PrefixFrom(siblingAddress, prefix.Bits())
			if !scope.prefixes[sibling] {
				break
			}
			delete(scope.prefixes, prefix)
			delete(scope.prefixes, sibling)
			prefix = netip.PrefixFrom(prefix.Addr(), prefix.Bits()-1).Masked()
			scope.prefixes[prefix] = true
		}
	}
	return scope, nil
}

func (s *TargetScope) ContainsPrefix(prefix netip.Prefix) bool {
	if !prefix.IsValid() || prefix.Addr().Is4In6() {
		return false
	}
	for bits := prefix.Bits(); bits >= 0; bits-- {
		if s.prefixes[netip.PrefixFrom(prefix.Addr(), bits).Masked()] {
			return true
		}
	}
	return false
}

func (s *TargetScope) ContainsIP(value string) bool {
	ip, err := netip.ParseAddr(value)
	return err == nil && ip.Zone() == "" && s.ContainsPrefix(netip.PrefixFrom(ip, ip.BitLen()))
}

func (s *TargetScope) Prefixes() []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(s.prefixes))
	for prefix := range s.prefixes {
		prefixes = append(prefixes, prefix)
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return prefixes
}

func (s *TargetScope) Targets() []string {
	targets := make([]string, 0, len(s.prefixes))
	for _, prefix := range s.Prefixes() {
		value := prefix.String()
		if prefix.Bits() == prefix.Addr().BitLen() {
			value = prefix.Addr().String()
		}
		targets = append(targets, value)
	}
	slices.Sort(targets)
	return targets
}

func (s *TargetScope) Count() *big.Int {
	count := new(big.Int)
	for prefix := range s.prefixes {
		count.Add(count, new(big.Int).Lsh(big.NewInt(1), uint(prefix.Addr().BitLen()-prefix.Bits())))
	}
	return count
}

func (s *TargetScope) Batches(ctx context.Context) iter.Seq2[[]string, error] {
	return func(yield func([]string, error) bool) {
		batch := make([]string, 0, TargetBatchSize)
		for _, prefix := range s.Prefixes() {
			for ip := prefix.Addr(); ip.IsValid() && prefix.Contains(ip); ip = ip.Next() {
				if err := ctx.Err(); err != nil {
					yield(nil, err)
					return
				}
				batch = append(batch, ip.String())
				if len(batch) == TargetBatchSize {
					if !yield(batch, nil) {
						return
					}
					batch = make([]string, 0, TargetBatchSize)
				}
			}
		}
		if len(batch) > 0 {
			yield(batch, nil)
		}
	}
}

func SelectTargetScope(project Project, requested []string) (*TargetScope, error) {
	allowed, err := NewTargetScope(project.Networks())
	if err != nil {
		return nil, err
	}
	if len(requested) == 0 {
		return allowed, nil
	}
	selected, err := NewTargetScope(requested)
	if err != nil {
		return nil, err
	}
	for _, prefix := range selected.Prefixes() {
		if !allowed.ContainsPrefix(prefix) {
			return nil, fmt.Errorf("%w：%s 不在项目范围内", ErrInvalid, prefix)
		}
	}
	return selected, nil
}
