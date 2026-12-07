package application

import "context"

type Store interface {
	RunDeletionStore
	ListAuditConversations(context.Context, int, int64) ([]AuditConversation, error)
	GetAuditConversation(context.Context, int, int64) (*AuditConversation, error)
	DeleteAuditConversation(context.Context, int, int64) error
	ProjectOverview(context.Context, int, string, int, int) (ProjectOverview, error)
	GetRun(context.Context, int, string, string) (*Run, error)
	GetRevision(context.Context, int, string, string) (*Revision, error)
	DeleteProject(context.Context, int, string) (ProjectDeletion, error)
	ListProjects(context.Context, int, int, int) ([]Project, int64, error)
	CreateProject(context.Context, int, CreateProject) (*Project, error)
	GetProject(context.Context, int, string, bool) (*Project, error)
	ListRevisions(context.Context, int, string, int, int) ([]Revision, int64, error)
	SaveRevision(context.Context, int, string, string, string, []SourceFile) (*Revision, error)
	ListRuns(context.Context, int, string, int, int) ([]Run, int64, error)
	CreateRun(context.Context, int, string, CreateRun, string) (*Run, error)
	ListFindings(context.Context, int, string, string, int, int) ([]Finding, int64, error)
}
