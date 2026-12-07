package application

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
)

type Facade struct {
	Store       Store
	SkillDigest string
	RunCleanup  *RunDeletionController
}

func validText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}
func ValidID(s string) bool {
	v, e := uuid.Parse(s)
	return e == nil && v != uuid.Nil && v.String() == s
}
func (f *Facade) CreateProject(ctx context.Context, user int, in CreateProject) (*Project, error) {
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if user <= 0 || in.OrganizationID <= 0 || in.DisplayName == "" || !validText(in.DisplayName, 200) || !validText(in.Description, 8000) {
		return nil, ErrInvalid
	}
	return f.Store.CreateProject(ctx, user, in)
}
func (f *Facade) Upload(ctx context.Context, user int, project, name string, raw []byte) (*Revision, error) {
	if !ValidID(project) || !validText(name, 200) || strings.TrimSpace(name) == "" {
		return nil, ErrInvalid
	}
	if _, err := f.Store.GetProject(ctx, user, project, true); err != nil {
		return nil, err
	}
	files, digest, err := ParseArchive(raw)
	if err != nil {
		return nil, err
	}
	return f.Store.SaveRevision(ctx, user, project, name, digest, files)
}
func (f *Facade) CreateRun(ctx context.Context, user int, project string, in CreateRun) (*Run, error) {
	in.Goal = strings.TrimSpace(in.Goal)
	if !ValidID(project) || !ValidID(in.RevisionID) || !ValidID(in.RequestID) || in.Goal == "" || !validText(in.Goal, 16000) || in.WorkerCount < 1 || in.WorkerCount > 10 || in.MaxTurns < 0 || in.MaxTurns > 200 || in.TimeoutSeconds < 0 || in.TimeoutSeconds > 86400 || len(in.LLMProfileIDs) > 8 {
		return nil, ErrInvalid
	}
	seen := map[string]bool{}
	for _, id := range in.LLMProfileIDs {
		if !ValidID(id) || seen[id] {
			return nil, ErrInvalid
		}
		seen[id] = true
	}
	return f.Store.CreateRun(ctx, user, project, in, f.SkillDigest)
}

func (f *Facade) DeleteProject(ctx context.Context, user int, id string) (ProjectDeletion, error) {
	if user <= 0 || !ValidID(id) {
		return ProjectDeletion{}, ErrInvalid
	}
	return f.Store.DeleteProject(ctx, user, id)
}
