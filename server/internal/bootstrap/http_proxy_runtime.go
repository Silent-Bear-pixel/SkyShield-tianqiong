package bootstrap

import (
	"github.com/yyhuni/lunafox/server/internal/httpoutbound"
	"github.com/yyhuni/lunafox/server/internal/modules/system/domain"
)

type httpProxyRuntime struct{ *httpoutbound.ProxyController }

func (r httpProxyRuntime) ProxyHealth() map[string]domain.HTTPProxyHealth {
	out := map[string]domain.HTTPProxyHealth{}
	for key, h := range r.Health() {
		out[key] = domain.HTTPProxyHealth{State: h.State, Attempts: h.Attempts, Successes: h.Successes, Failures: h.Failures, LatencyMS: h.LatencyMS, InFlight: h.InFlight, LastUsedAt: h.LastUsedAt, CooldownUntil: h.CooldownUntil}
	}
	return out
}
