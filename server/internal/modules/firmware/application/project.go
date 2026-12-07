package application

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const Kind = "firmware_audit"
const BaselineVersion = "iot-static-1.2"
const MaxImageBytes int64 = 2 << 30

var (
	ErrDeleted     = errors.New("该创建请求对应的任务已删除，请新建分析任务")
	ErrInvalid     = errors.New("固件参数无效")
	ErrNotFound    = errors.New("固件资源不存在或无访问权限")
	ErrForbidden   = errors.New("需要分析员或管理员权限")
	ErrConflict    = errors.New("请求编号已用于不同参数")
	ErrBusy        = errors.New("项目仍有正在执行的任务，请先停止")
	ErrUnavailable = errors.New("固件分析执行环境不可用")
)

type Project struct {
	ID               string    `json:"id"`
	DisplayName      string    `json:"displayName"`
	Description      string    `json:"description"`
	OrganizationID   int       `json:"organizationId"`
	OrganizationName string    `json:"organizationName"`
	AssetID          int64     `json:"assetId,string"`
	ImageCount       int64     `json:"imageCount"`
	RunCount         int64     `json:"runCount"`
	FindingCount     int64     `json:"findingCount"`
	CreatedAt        time.Time `json:"createdAt"`
}
type CreateProject struct {
	DisplayName    string `json:"displayName"`
	Description    string `json:"description"`
	OrganizationID int    `json:"organizationId"`
}
type Image struct {
	ID          string    `json:"id"`
	ProjectID   string    `json:"projectId"`
	DisplayName string    `json:"displayName"`
	SHA256      string    `json:"sha256"`
	Size        int64     `json:"size"`
	StorageKey  string    `json:"-"`
	CreatedAt   time.Time `json:"createdAt"`
}
type CreateRun struct {
	ImageID       string   `json:"imageId"`
	RequestID     string   `json:"requestId"`
	Goal          string   `json:"goal"`
	LLMProfileIDs []string `json:"llmProfileIds"`
	Conversation  bool     `json:"conversation"`
}
type Run struct {
	Revision        int64           `json:"-"`
	ID              string          `json:"id"`
	ProjectID       string          `json:"projectId"`
	ImageID         string          `json:"imageId"`
	TaskID          int64           `json:"taskId,string"`
	Status          string          `json:"status"`
	Queued          bool            `json:"queued"`
	Goal            string          `json:"goal"`
	ErrorMessage    string          `json:"errorMessage"`
	BaselineVersion string          `json:"baselineVersion"`
	Analysis        json.RawMessage `json:"analysis"`
	Report          string          `json:"report"`
	ReportName      string          `json:"reportName"`
	CreatedAt       time.Time       `json:"createdAt"`
}
type Conversation struct {
	ID           int64      `json:"id,string"`
	ProjectID    string     `json:"projectId"`
	RunID        string     `json:"runId"`
	DisplayName  string     `json:"displayName"`
	LLMProfileID *string    `json:"llmProfileId"`
	PinnedAt     *time.Time `json:"pinnedAt"`
	Running      bool       `json:"running"`
	CreatedAt    time.Time  `json:"createdAt"`
	UpdatedAt    time.Time  `json:"updatedAt"`
}
type Binding struct {
	Project Project
	Image   Image
	Run     Run
}

func ValidID(s string) bool {
	u, e := uuid.Parse(s)
	return e == nil && u != uuid.Nil && u.String() == s
}
func ValidText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}
