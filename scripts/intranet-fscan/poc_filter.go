package WebScan

import "strings"

func skyshieldMatchPOC(name, filter string) bool {
	for _, part := range strings.Split(filter, ",") {
		if part != "" && strings.Contains(strings.ToLower(name), strings.ToLower(strings.TrimSpace(part))) { return true }
	}
	return false
}
