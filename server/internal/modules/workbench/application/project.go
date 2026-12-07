package application

import (
	"encoding/json"
	"errors"
	"time"
)

const CodeAudit = "code_audit"

var (
	ErrProjectBusy = errors.New("project has active tasks or conversations")
	ErrInvalid     = errors.New("invalid workbench input")
	ErrNotFound    = errors.New("workbench resource not found")
	ErrForbidden   = errors.New("workbench write requires analyst or admin")
	ErrConflict    = errors.New("request ID already used with different input")
)

type Project struct {
	ID               string    `json:"id"`
	DisplayName      string    `json:"displayName"`
	Kind             string    `json:"kind"`
	OrganizationID   int       `json:"organizationId"`
	OrganizationName string    `json:"organizationName"`
	AssetID          int64     `json:"assetId,string"`
	Description      string    `json:"description"`
	CreatedAt        time.Time `json:"createdAt"`
}

type Revision struct {
	ID          string    `json:"id"`
	ProjectID   string    `json:"projectId"`
	DisplayName string    `json:"displayName"`
	SHA256      string    `json:"sha256"`
	FileCount   int       `json:"fileCount"`
	TotalBytes  int64     `json:"totalBytes"`
	CreatedAt   time.Time `json:"createdAt"`
}

type SourceFile struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Text    bool   `json:"text"`
	Content []byte `json:"-"`
}

type Run struct {
	Checkpoints  []AuditCheckpoint `json:"checkpoints,omitempty" gorm:"-"`
	ID           string            `json:"id"`
	ProjectID    string            `json:"projectId"`
	RevisionID   string            `json:"revisionId"`
	TaskID       int64             `json:"taskId,string"`
	Status       string            `json:"status"`
	Queued       bool              `json:"queued"`
	ErrorMessage string            `json:"errorMessage"`
	Goal         string            `json:"goal"`
	SkillDigest  string            `json:"skillDigest"`
	CreatedAt    time.Time         `json:"createdAt"`
	CompletedAt  *time.Time        `json:"completedAt"`
	FindingCount int               `json:"findingCount"`
}

type ProjectDeletion struct {
	ID          string `json:"id"`
	Files       int64  `json:"files"`
	SourceBytes int64  `json:"sourceBytes"`
}

type Finding struct {
	VulnClass       string          `json:"vulnclass" gorm:"column:vulnclass"`
	ID              int64           `json:"id,string"`
	VulnerabilityID *int            `json:"vulnerabilityId"`
	DisplayName     string          `json:"displayName"`
	Severity        string          `json:"severity"`
	Summary         string          `json:"summary"`
	Evidence        json.RawMessage `json:"evidence"`
	IsReviewed      bool            `json:"isReviewed"`
	CreatedAt       time.Time       `json:"createdAt"`
}

type CreateProject struct {
	DisplayName    string `json:"displayName"`
	OrganizationID int    `json:"organizationId"`
	Description    string `json:"description"`
}

type CreateRun struct {
	RevisionID     string   `json:"revisionId"`
	RequestID      string   `json:"requestId"`
	Goal           string   `json:"goal"`
	WorkerCount    int      `json:"workerCount"`
	MaxTurns       int      `json:"maxTurns"`
	TimeoutSeconds int      `json:"timeoutSeconds"`
	LLMProfileIDs  []string `json:"llmProfileIds"`
	Conversation   bool     `json:"conversation,omitempty"`
}
