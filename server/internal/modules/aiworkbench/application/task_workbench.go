package application

import (
	"context"
	"strings"
)

// Empty retains the default ASM workbench; other kinds are explicit scopes.
func ValidWorkbenchKind(kind string) bool {
	switch kind {
	case "", "asm", "code_audit", "internal_pentest", "firmware_audit":
		return true
	default:
		return false
	}
}

type WorkbenchToolStore interface {
	ListWorkbenchToolExecutions(context.Context, int, string, int64, int, bool, string) ([]TaskToolExecution, error)
}

func (f *TaskFacade) WorkbenchToolExecutions(ctx context.Context, user int, query string, before int64, kind string) ([]TaskToolExecution, error) {
	query = strings.TrimSpace(query)
	if !ValidWorkbenchKind(kind) || kind == "" || user <= 0 || before < 0 || len(query) > 200 {
		return nil, ErrInvalidInput
	}
	store, ok := f.store.(WorkbenchToolStore)
	if !ok {
		return nil, ErrTaskNotFound
	}
	return store.ListWorkbenchToolExecutions(ctx, user, query, before, 51, false, kind)
}

func (f *TaskFacade) WorkbenchToolExecution(ctx context.Context, user int, id int64, kind string) (*TaskToolExecution, error) {
	if !ValidWorkbenchKind(kind) || kind == "" || user <= 0 || id <= 0 {
		return nil, ErrInvalidInput
	}
	store, ok := f.store.(WorkbenchToolStore)
	if !ok {
		return nil, ErrTaskNotFound
	}
	items, err := store.ListWorkbenchToolExecutions(ctx, user, "", id, 1, true, kind)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, ErrTaskNotFound
	}
	return &items[0], nil
}
