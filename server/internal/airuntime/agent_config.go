package airuntime

import (
	"context"
	"github.com/Autumn-27/norma/tool"
)

// AgentConfig is resolved by the host for each new run. Zero adds no Agent
// limit; any explicitly configured task limit remains independent.
type AgentConfig struct {
	Key                   string
	Enabled               bool
	MaxTurns              int
	RunSeconds            int
	AdditionalPrompt      string
	SearchAssetsEnabled   bool
	RegisterAssetsEnabled bool
}
type AgentConfigResolver func(context.Context, int, string) (AgentConfig, error)
type assetSearchGrantKey struct{}

func withAssetSearchGrant(ctx context.Context, allowed bool) context.Context {
	return context.WithValue(ctx, assetSearchGrantKey{}, allowed)
}
func AssetSearchAllowed(ctx context.Context) bool {
	allowed, ok := ctx.Value(assetSearchGrantKey{}).(bool)
	return !ok || allowed
}

func DefaultAgentConfig(key string) AgentConfig {
	// All roles run without implicit turn or wall-clock limits. An administrator
	// may explicitly opt into a limit; zero never introduces a fallback timeout.
	return AgentConfig{
		Key:                   key,
		Enabled:               true,
		SearchAssetsEnabled:   true,
		RegisterAssetsEnabled: true,
	}
}

// FilterAgentTools applies the administrator's per-Agent platform tool grants.
// Core graph tools are governed separately and are not introduced by this list.
func FilterAgentTools(config AgentConfig, tools []tool.CoreTool) []tool.CoreTool {
	allowed := make([]tool.CoreTool, 0, len(tools))
	for _, item := range tools {
		if (item.Name() == "search_platform_assets" || item.Name() == "list_assets" || item.Name() == "list_untested_assets") && !config.SearchAssetsEnabled {
			continue
		}
		if item.Name() == "insert_assets" && !config.RegisterAssetsEnabled {
			continue
		}
		allowed = append(allowed, item)
	}
	return allowed
}
