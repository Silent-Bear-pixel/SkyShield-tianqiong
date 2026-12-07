package application

import (
	"context"
	"io"

	"github.com/yyhuni/lunafox/server/internal/airuntime"
)

type Store interface {
	DeletionStore
	VulnerabilityStore
	ListProjects(context.Context, int, int, int) ([]Project, int64, error)
	CreateProject(context.Context, int, CreateProject) (*Project, error)
	GetProject(context.Context, int, string, bool) (*Project, error)
	DeleteProject(context.Context, int, string) error
	Images(context.Context, int, string, int, int) ([]Image, int64, error)
	SaveImage(context.Context, int, Image) (*Image, error)
	CreateRun(context.Context, int, string, CreateRun) (*Run, error)
	Runs(context.Context, int, string, int, int) ([]Run, int64, error)
	GetRun(context.Context, int, string, string) (*Run, error)
	Overview(context.Context, int, string, int, int) (Overview, error)
	Conversations(context.Context, int, int64) ([]Conversation, error)
	Conversation(context.Context, int, int64) (*Conversation, error)
	DeleteConversation(context.Context, int, int64) error
	Binding(context.Context, airuntime.TaskExecution) (Binding, error)
	EnsureAuditGoal(context.Context, airuntime.TaskExecution) (int64, error)
	SaveEvidence(context.Context, airuntime.TaskExecution, Evidence) (Evidence, error)
	Evidence(context.Context, int, string, string, string) (Evidence, error)
	EvidenceList(context.Context, int, string, string, int, int) ([]Evidence, int64, error)
	EvidenceForExecution(context.Context, airuntime.TaskExecution, []string) ([]Evidence, error)
	Checks(context.Context, int, string, string) ([]CheckResult, error)
	SaveCheck(context.Context, airuntime.TaskExecution, CheckResult) error
	Findings(context.Context, int, string, string) ([]Finding, error)
	SaveAnalysis(context.Context, airuntime.TaskExecution, Analysis) error
	SaveMemoryReview(context.Context, airuntime.TaskExecution, MemoryReview) error
	EnsureCoverage(context.Context, airuntime.TaskExecution) error
	SaveCoverage(context.Context, airuntime.TaskExecution, CoverageUpdate) error
	SaveReport(context.Context, airuntime.TaskExecution, int64, string, string) error
}
type Storage interface {
	Put(context.Context, string, io.Reader) (Image, error)
	Remove(string) error
}
type ReportPDFRenderer interface {
	Render(context.Context, Report) ([]byte, error)
}
type Runner interface {
	Capabilities(context.Context) ([]Capability, error)
	Execute(context.Context, Binding, ToolRequest) (Evidence, error)
}
