package dto

import (
	"time"

	systemapp "github.com/yyhuni/lunafox/server/internal/modules/system/application"
)

type HTTPProxySettingsResponse struct {
	Name       string                   `json:"name"`
	Enabled    bool                     `json:"enabled"`
	Configured bool                     `json:"configured"`
	Proxies    []HTTPProxyEntryResponse `json:"proxies"`
	UpdatedAt  *time.Time               `json:"updatedAt"`
}

type HTTPProxyEntryResponse struct {
	ID            string     `json:"id"`
	Address       string     `json:"address"`
	State         string     `json:"state"`
	Attempts      uint64     `json:"attempts"`
	Successes     uint64     `json:"successes"`
	Failures      uint64     `json:"failures"`
	LatencyMS     float64    `json:"latencyMs"`
	InFlight      int        `json:"inFlight"`
	LastUsedAt    *time.Time `json:"lastUsedAt"`
	CooldownUntil *time.Time `json:"cooldownUntil"`
}

func HTTPProxySettingsOutput(view systemapp.HTTPProxySettingsView) HTTPProxySettingsResponse {
	proxies := make([]HTTPProxyEntryResponse, 0, len(view.Proxies))
	for _, item := range view.Proxies {
		h := item.Health
		proxies = append(proxies, HTTPProxyEntryResponse{ID: item.ID, Address: item.Address, State: h.State, Attempts: h.Attempts, Successes: h.Successes, Failures: h.Failures, LatencyMS: h.LatencyMS, InFlight: h.InFlight, LastUsedAt: h.LastUsedAt, CooldownUntil: h.CooldownUntil})
	}
	return HTTPProxySettingsResponse{
		Name:       "admin/system/httpProxy/current",
		Enabled:    view.Enabled,
		Configured: view.Configured,
		Proxies:    proxies,
		UpdatedAt:  view.UpdatedAt,
	}
}
