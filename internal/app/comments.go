package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// AddComment stores a note on a case, host or image.
func (a *App) AddComment(ctx context.Context, targetType, targetID string, authorUserID int64, body string) (core.Comment, error) {
	targetType = strings.ToLower(strings.TrimSpace(targetType))
	targetID = strings.TrimSpace(targetID)
	body = strings.TrimSpace(body)
	if body == "" {
		return core.Comment{}, fmt.Errorf("%w: comment cannot be empty", core.ErrInvalid)
	}
	if len(body) > 4000 {
		return core.Comment{}, fmt.Errorf("%w: comment is too long (max 4000 characters)", core.ErrInvalid)
	}
	switch targetType {
	case "case":
		if _, err := a.store.GetCaseRow(ctx, targetID); err != nil {
			return core.Comment{}, err
		}
	case "host":
		if _, err := a.store.GetHost(ctx, targetID); err != nil {
			return core.Comment{}, err
		}
	case "image":
		if _, err := a.store.GetImage(ctx, targetID); err != nil {
			return core.Comment{}, err
		}
	default:
		return core.Comment{}, fmt.Errorf("%w: unknown comment target %q", core.ErrInvalid, targetType)
	}
	id, err := a.store.InsertComment(ctx, targetType, targetID, authorUserID, body)
	if err != nil {
		return core.Comment{}, err
	}
	return core.Comment{
		ID:         id,
		TargetType: targetType,
		TargetID:   targetID,
		Author:     a.store.GetCommentAuthor(ctx, authorUserID),
		Body:       body,
		CreatedAt:  time.Now(),
	}, nil
}

// ListComments returns comments for a case, host or image, oldest first.
func (a *App) ListComments(ctx context.Context, targetType, targetID string) ([]core.Comment, error) {
	comments, err := a.store.ListComments(ctx, targetType, targetID)
	if err != nil {
		return nil, err
	}
	if comments == nil {
		comments = []core.Comment{}
	}
	return comments, nil
}
