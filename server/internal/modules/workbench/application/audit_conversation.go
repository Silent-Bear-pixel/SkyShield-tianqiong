package application

import (
	"context"
	"time"
)

type AuditConversation struct {
	ID           int64      `json:"id,string"`
	DisplayName  string     `json:"displayName"`
	LLMProfileID *string    `json:"llmProfileId"`
	PinnedAt     *time.Time `json:"pinnedAt"`
	Running      bool       `json:"running"`
	CreatedAt    time.Time  `json:"createdAt"`
	UpdatedAt    time.Time  `json:"updatedAt"`
}

func (f *Facade) Conversations(ctx context.Context, user int, before int64) ([]AuditConversation, error) {
	if user <= 0 || before < 0 {
		return nil, ErrInvalid
	}
	return f.Store.ListAuditConversations(ctx, user, before)
}

func (f *Facade) Conversation(ctx context.Context, user int, id int64) (*AuditConversation, error) {
	if user <= 0 || id <= 0 {
		return nil, ErrInvalid
	}
	return f.Store.GetAuditConversation(ctx, user, id)
}

func (f *Facade) DeleteConversation(ctx context.Context, user int, id int64) error {
	if user <= 0 || id <= 0 {
		return ErrInvalid
	}
	return f.Store.DeleteAuditConversation(ctx, user, id)
}
