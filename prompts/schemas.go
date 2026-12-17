package prompts

import (
	"fmt"
	"strings"

	"github.com/blackcow02/vuln2own/internal/core"
)

// Task names used for MODEL_<TASK> overrides and model_calls.task.
const (
	TaskFuzzyMerge   = "fuzzy_merge"
	TaskOwner        = "owner"
	TaskPriority     = "priority"
	TaskReachability = "reachability"
	TaskFix          = "fix"
	TaskDigest       = "digest"
)

// FuzzyMatch is one proposed merge of candidate rows.
type FuzzyMatch struct {
	IDs        []string `json:"ids"`
	Confidence string   `json:"confidence"` // high | medium | low
	Reasoning  string   `json:"reasoning"`
}

// FuzzyMergeOutput is the fuzzy_merge task reply.
type FuzzyMergeOutput struct {
	Matches   []FuzzyMatch `json:"matches"`
	Unmatched []string     `json:"unmatched"`
}

// OwnerOutput is the owner task reply.
type OwnerOutput struct {
	Team        string   `json:"team"`
	Person      string   `json:"person"`
	Confidence  string   `json:"confidence"` // high | conflicting | unknown
	ReliedOn    []string `json:"relied_on"`
	StaleRecord bool     `json:"stale_record"`
	Reasoning   string   `json:"reasoning"`
}

// PriorityOutput is the priority task reply.
type PriorityOutput struct {
	Priority  string   `json:"priority"` // critical | high | medium | low
	ReliedOn  []string `json:"relied_on"`
	Reasoning string   `json:"reasoning"`
}

// ReachabilityOutput is the reachability task reply.
type ReachabilityOutput struct {
	Reachability string   `json:"reachability"` // reachable | not_reachable | unknown
	ReliedOn     []string `json:"relied_on"`
	Reasoning    string   `json:"reasoning"`
}

// FixOutput is the fix task reply. FixedVersion must come from the data or be
// empty; the model may not invent versions.
type FixOutput struct {
	Outline      string   `json:"outline"`
	Steps        []string `json:"steps"`
	Alternatives []string `json:"alternatives,omitempty"`
	FixedVersion string   `json:"fixed_version"`
	ReliedOn     []string `json:"relied_on"`
	Reasoning    string   `json:"reasoning"`
}

// DigestCase is one case summary inside a team digest.
type DigestCase struct {
	ID     string `json:"id"`
	Why    string `json:"why"`
	Action string `json:"action"`
}

// DigestOutput is the digest task reply.
type DigestOutput struct {
	Message string       `json:"message"`
	Cases   []DigestCase `json:"cases"`
}

// ValidateReliedOn enforces the grounding rule (ADR 0003): every evidence id
// the model cites must exist in the evidence given to it.
func ValidateReliedOn(reliedOn []string, evidence []core.Evidence) error {
	if len(reliedOn) == 0 {
		return fmt.Errorf("relied_on is empty")
	}
	known := make(map[string]bool, len(evidence))
	for _, e := range evidence {
		known[e.ID] = true
	}
	for _, id := range reliedOn {
		if !known[id] {
			return fmt.Errorf("relied_on cites unknown evidence id %q", id)
		}
	}
	return nil
}

// ValidateOwner checks an owner reply's enumerated values and grounding.
func ValidateOwner(o OwnerOutput, evidence []core.Evidence) error {
	switch strings.ToLower(o.Confidence) {
	case "high", "conflicting", "unknown":
	default:
		return fmt.Errorf("owner confidence %q is not high, conflicting or unknown", o.Confidence)
	}
	if strings.TrimSpace(o.Team) == "" && o.Confidence != "unknown" {
		return fmt.Errorf("owner team is empty with confidence %q", o.Confidence)
	}
	return ValidateReliedOn(o.ReliedOn, evidence)
}

// ValidatePriority checks a priority reply.
func ValidatePriority(p PriorityOutput, evidence []core.Evidence) error {
	switch strings.ToLower(p.Priority) {
	case "critical", "high", "medium", "low":
	default:
		return fmt.Errorf("priority %q is not critical, high, medium or low", p.Priority)
	}
	return ValidateReliedOn(p.ReliedOn, evidence)
}

// ValidateReachability checks a reachability reply.
func ValidateReachability(r ReachabilityOutput, evidence []core.Evidence) error {
	switch strings.ToLower(r.Reachability) {
	case "reachable", "not_reachable", "unknown":
	default:
		return fmt.Errorf("reachability %q is not reachable, not_reachable or unknown", r.Reachability)
	}
	return ValidateReliedOn(r.ReliedOn, evidence)
}

// ValidateFix checks a fix reply and that fixed_version matches the data.
func ValidateFix(f FixOutput, evidence []core.Evidence, knownFixedVersions []string) error {
	if strings.TrimSpace(f.Outline) == "" {
		return fmt.Errorf("fix outline is empty")
	}
	if f.FixedVersion != "" {
		found := false
		for _, v := range knownFixedVersions {
			if v == f.FixedVersion {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("fixed_version %q is not one of the known fixed versions", f.FixedVersion)
		}
	}
	return ValidateReliedOn(f.ReliedOn, evidence)
}

// ValidateDigest checks that the digest has a message and only cites case ids
// it was given.
func ValidateDigest(o DigestOutput, caseIDs []string) error {
	if strings.TrimSpace(o.Message) == "" {
		return fmt.Errorf("digest message is empty")
	}
	known := make(map[string]bool, len(caseIDs))
	for _, id := range caseIDs {
		known[id] = true
	}
	for _, c := range o.Cases {
		if !known[c.ID] {
			return fmt.Errorf("digest cites unknown case id %q", c.ID)
		}
	}
	return nil
}

// ValidateFuzzyMerge checks that every matched id was in the batch and that
// confidence is high, medium or low.
func ValidateFuzzyMerge(o FuzzyMergeOutput, batchIDs []string) error {
	inBatch := make(map[string]bool, len(batchIDs))
	for _, id := range batchIDs {
		inBatch[id] = true
	}
	for _, m := range o.Matches {
		if len(m.IDs) < 2 {
			return fmt.Errorf("match must join at least two ids, got %v", m.IDs)
		}
		switch strings.ToLower(m.Confidence) {
		case "high", "medium", "low":
		default:
			return fmt.Errorf("match confidence %q is not high, medium or low", m.Confidence)
		}
		for _, id := range m.IDs {
			if !inBatch[id] {
				return fmt.Errorf("match cites id %q that was not in the batch", id)
			}
		}
	}
	return nil
}
