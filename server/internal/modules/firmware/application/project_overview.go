package application

import (
	"context"
	"time"
)

type SeverityCounts struct {
	Critical int64 `json:"critical"`
	High     int64 `json:"high"`
	Medium   int64 `json:"medium"`
	Low      int64 `json:"low"`
	Info     int64 `json:"info"`
	Unknown  int64 `json:"unknown"`
}

type ProjectMetrics struct {
	ID               string     `json:"id"`
	DisplayName      string     `json:"displayName"`
	OrganizationName string     `json:"organizationName"`
	ImageCount       int64      `json:"imageCount"`
	FindingCount     int64      `json:"findingCount"`
	TypeCount        int64      `json:"typeCount"`
	RunCount         int64      `json:"runCount"`
	LastAuditAt      *time.Time `json:"lastAuditAt"`
	SeverityCounts
}

type FindingTypeCount struct {
	Category string `json:"category"`
	Count    int64  `json:"count"`
}

type Overview struct {
	ProjectCount         int64 `json:"projectCount"`
	ProjectsWithFindings int64 `json:"projectsWithFindings"`
	ImageCount           int64 `json:"imageCount"`
	RunCount             int64 `json:"runCount"`
	RunningCount         int64 `json:"runningCount"`
	ReportCount          int64 `json:"reportCount"`
	FindingCount         int64 `json:"findingCount"`
	TypeCount            int64 `json:"typeCount"`
	SeverityCounts
	Types     []FindingTypeCount `json:"types" gorm:"-"`
	Projects  []ProjectMetrics   `json:"projects" gorm:"-"`
	Page      int                `json:"page"`
	PageSize  int                `json:"pageSize"`
	UpdatedAt time.Time          `json:"updatedAt"`
}

func (f *Facade) Overview(ctx context.Context, user int, project string, page, size int) (Overview, error) {
	if user <= 0 || page < 1 || page > 100000 || size < 1 || size > 100 || (project != "" && !ValidID(project)) {
		return Overview{}, ErrInvalid
	}
	return f.Store.Overview(ctx, user, project, page, size)
}
