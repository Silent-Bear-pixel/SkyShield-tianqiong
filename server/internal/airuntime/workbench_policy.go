package airuntime

import (
	"context"
	"errors"

	"github.com/Autumn-27/norma/tool"
)

// A specialized workbench replaces all host capabilities, rather than trying
// to subtract a changing list of dangerous tools from the generic agent.
type WorkbenchPolicy interface {
	SystemPrompt() string
	TransformTools(context.Context, string, []tool.CoreTool) []tool.CoreTool
}
type WorkbenchResolver func(context.Context, TaskExecution) (WorkbenchPolicy, error)

// A chat controller owns durable workbench completion, independently of the
// model's decision to end one reply. Empty continuation means work is complete
// (or the user requested a question-only interaction).
type WorkbenchChatController interface {
	BeginChat(context.Context) error
	ChatContinuation(context.Context) (string, error)
}

// Optional turn guidance refreshes workflow state even when the model keeps
// calling tools without ending its response. Nil Tools preserves capabilities.
type WorkbenchChatTurn struct {
	Instruction string
	Tools       []string
}
type WorkbenchChatTurnPolicy interface {
	ChatTurn(context.Context) (WorkbenchChatTurn, error)
}
type WorkbenchChatResult interface {
	ChatResult(context.Context) (string, error)
}

func (r *TaskRunner) SetWorkbenchResolver(resolve WorkbenchResolver) { r.workbench = resolve }
func (r *TaskRunner) workbenchPolicy(ctx context.Context, task TaskExecution) (WorkbenchPolicy, error) {
	if task.WorkbenchKind == "" || task.WorkbenchKind == "asm" {
		return nil, nil
	}
	if r.workbench == nil {
		return nil, errors.New("workbench executor is unavailable")
	}
	policy, err := r.workbench(ctx, task)
	if err == nil && policy == nil {
		err = errors.New("workbench executor is unavailable")
	}
	return policy, err
}
