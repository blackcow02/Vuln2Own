package merge

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/blackcow02/vuln2own/internal/core"
	"github.com/blackcow02/vuln2own/prompts"
)

// Candidate is one row sent to the fuzzy_merge model task.
type Candidate struct {
	ID               string `json:"id"`
	Asset            string `json:"asset"`
	Package          string `json:"package"`
	InstalledVersion string `json:"installed_version,omitempty"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	CVE              string `json:"cve,omitempty"`
	Severity         string `json:"severity,omitempty"`
	Source           string `json:"source,omitempty"`
}

// CandidateFromFinding converts a finding to a fuzzy-merge candidate.
func CandidateFromFinding(f core.Finding) Candidate {
	return Candidate{
		ID:               f.ID,
		Asset:            f.Asset,
		Package:          f.Package,
		InstalledVersion: f.InstalledVersion,
		FixedVersion:     f.FixedVersion,
		CVE:              f.CVE,
		Severity:         string(f.Severity),
		Source:           string(f.Source),
	}
}

// Model is the infer client surface fuzzy merge needs.
type Model interface {
	Call(ctx context.Context, task, system, user string, out any) error
}

// Match is one proposed merge decision.
type Match struct {
	IDs        []string
	Confidence string // high | medium | low (normalized lowercase)
	Reasoning  string
}

// FuzzyResult splits model decisions into applied (high confidence) and review (medium/low).
type FuzzyResult struct {
	Applied []Match
	Review  []Match
}

type fuzzyMergeRequest struct {
	Candidates []Candidate `json:"candidates"`
}

// FuzzyMerge sends candidates to the model in batches (batchSize; default 40 when <= 0) using
// task "fuzzy_merge" and prompts.Render("fuzzy_merge", nil) as the system prompt; the user
// message is JSON {"candidates":[...]}. Each batch reply is decoded into prompts.FuzzyMergeOutput
// and validated with prompts.ValidateFuzzyMerge. High-confidence matches go to Applied, the rest
// to Review. Deterministic ordering: batch order, then reply order.
func FuzzyMerge(ctx context.Context, model Model, candidates []Candidate, batchSize int) (FuzzyResult, error) {
	var result FuzzyResult
	if len(candidates) == 0 {
		return result, nil
	}
	if batchSize <= 0 {
		batchSize = 40
	}
	system, err := prompts.Render("fuzzy_merge", nil)
	if err != nil {
		return FuzzyResult{}, fmt.Errorf("render fuzzy_merge prompt: %w", err)
	}

	for start := 0; start < len(candidates); start += batchSize {
		end := start + batchSize
		if end > len(candidates) {
			end = len(candidates)
		}
		batch := candidates[start:end]

		user, err := json.Marshal(fuzzyMergeRequest{Candidates: batch})
		if err != nil {
			return FuzzyResult{}, fmt.Errorf("marshal fuzzy_merge batch: %w", err)
		}

		var out prompts.FuzzyMergeOutput
		if err := model.Call(ctx, prompts.TaskFuzzyMerge, system, string(user), &out); err != nil {
			return FuzzyResult{}, fmt.Errorf("call fuzzy_merge model: %w", err)
		}

		batchIDs := make([]string, len(batch))
		for i, c := range batch {
			batchIDs[i] = c.ID
		}
		if err := prompts.ValidateFuzzyMerge(out, batchIDs); err != nil {
			return FuzzyResult{}, fmt.Errorf("validate fuzzy_merge reply: %w", err)
		}

		for _, m := range out.Matches {
			match := Match{
				IDs:        append([]string(nil), m.IDs...),
				Confidence: strings.ToLower(strings.TrimSpace(m.Confidence)),
				Reasoning:  m.Reasoning,
			}
			if match.Confidence == "high" {
				result.Applied = append(result.Applied, match)
			} else {
				result.Review = append(result.Review, match)
			}
		}
	}
	return result, nil
}
