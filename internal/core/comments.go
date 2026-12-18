package core

import "time"

// Comment is a note attached to a case, host or image.
type Comment struct {
	ID         int64     `json:"id"`
	TargetType string    `json:"target_type"` // case | host | image
	TargetID   string    `json:"target_id"`
	Author     string    `json:"author,omitempty"`
	Body       string    `json:"body"`
	CreatedAt  time.Time `json:"created_at"`
}
