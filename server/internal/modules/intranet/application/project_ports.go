package application

import (
	"encoding/json"
	"fmt"
	"slices"
)

const (
	MaxTaskPorts       = 256
	deploymentPortFrom = 8000
	deploymentPortTo   = 10000
	MaxInventoryPorts  = 65535
)

func DefaultTaskPorts() []int {
	return []int{21, 22, 25, 53, 80, 88, 135, 139, 389, 443, 445, 636, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 9200, 27017}
}

func NormalizePorts(values []int) ([]int, error) {
	if len(values) == 0 {
		values = append(DefaultTaskPorts(), 23, 3268, 3269, 5986, 6443, 11211)
		for port := deploymentPortFrom; port <= deploymentPortTo; port++ {
			values = append(values, port)
		}
	}
	return normalizePortList(values, MaxInventoryPorts)
}

func normalizePortList(values []int, limit int) ([]int, error) {
	seen := make(map[int]bool)
	out := make([]int, 0, min(len(values), limit))
	for _, port := range values {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w：端口必须在 1–65535 之间", ErrInvalid)
		}
		if seen[port] {
			continue
		}
		if len(out) == limit {
			return nil, fmt.Errorf("%w：最多选择 %d 个不同端口", ErrInvalid, limit)
		}
		seen[port] = true
		out = append(out, port)
	}
	slices.Sort(out)
	return out, nil
}

// ForTask returns only the ports granted to assessments and agent tasks.
// Removing a port from the project's inventory also removes it from this view.
func (p Project) ForTask() Project {
	if len(p.BasePorts) == 0 {
		return p
	}
	inventory := p.PortNumbers()
	slices.Sort(inventory)
	var base []int
	_ = json.Unmarshal(p.BasePorts, &base)
	allowed := make([]int, 0, len(base))
	for _, port := range base {
		if _, present := slices.BinarySearch(inventory, port); present {
			allowed = append(allowed, port)
		}
	}
	p.Ports, _ = json.Marshal(allowed)
	p.BasePorts = nil
	return p
}

func (p Project) ScanPorts(mode string, taskID *int64, requested []int) ([]int, error) {
	limit := MaxInventoryPorts
	if mode != "discovery" || taskID != nil {
		p = p.ForTask()
		limit = MaxTaskPorts
	}
	allowed := p.PortNumbers()
	slices.Sort(allowed)
	if len(requested) == 0 {
		requested = allowed
	}
	if len(requested) == 0 {
		return nil, fmt.Errorf("%w：本项目没有适用于该任务的端口", ErrInvalid)
	}
	ports, err := normalizePortList(requested, limit)
	if err != nil {
		return nil, err
	}
	for _, port := range ports {
		if _, present := slices.BinarySearch(allowed, port); !present {
			return nil, fmt.Errorf("%w：端口 %d 不在该任务的项目范围内", ErrInvalid, port)
		}
	}
	return ports, nil
}
