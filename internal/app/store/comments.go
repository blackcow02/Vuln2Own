package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// InsertComment stores a note on a case, host or image and returns its id.
func (s *Store) InsertComment(ctx context.Context, targetType, targetID string, authorUserID int64, body string) (int64, error) {
	var author any
	if authorUserID != 0 {
		author = authorUserID
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO comments (target_type, target_id, author_user_id, body, created_at)
		VALUES (?, ?, ?, ?, ?)`, targetType, targetID, author, body, formatTime(time.Now()))
	if err != nil {
		return 0, fmt.Errorf("insert comment: %w", err)
	}
	return res.LastInsertId()
}

// ListComments returns the comments for a target, oldest first, with the
// author's name.
func (s *Store) ListComments(ctx context.Context, targetType, targetID string) ([]core.Comment, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id, c.target_type, c.target_id, COALESCE(u.name, ''), c.body, c.created_at
		FROM comments c
		LEFT JOIN users u ON u.id = c.author_user_id
		WHERE c.target_type = ? AND c.target_id = ?
		ORDER BY c.id`, targetType, targetID)
	if err != nil {
		return nil, fmt.Errorf("list comments: %w", err)
	}
	defer rows.Close()
	var out []core.Comment
	for rows.Next() {
		var (
			c         core.Comment
			createdAt string
		)
		if err := rows.Scan(&c.ID, &c.TargetType, &c.TargetID, &c.Author, &c.Body, &createdAt); err != nil {
			return nil, err
		}
		c.CreatedAt, _ = parseTime(createdAt)
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCommentAuthor returns the author name for a user id (empty if unknown).
func (s *Store) GetCommentAuthor(ctx context.Context, userID int64) string {
	var name sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT name FROM users WHERE id = ?`, userID).Scan(&name); err != nil {
		return ""
	}
	return name.String
}
