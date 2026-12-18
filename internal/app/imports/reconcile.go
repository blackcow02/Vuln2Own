package imports

// FindingState is the stored state of a finding before an import is applied.
type FindingState struct {
	ID               string
	Key              string // exact-match key: normalized host/asset + cve + package
	Host             string
	Status           string // "open" | "resolved"
	FirstSeenImport  string
	LastSeenImport   string
	ResolvedByImport string
}

// IncomingFinding is a finding reported by the current import.
type IncomingFinding struct {
	ID   string
	Key  string
	Host string
}

// ReconcileOptions controls how an import is reconciled against previous state.
type ReconcileOptions struct {
	ImportID            string
	MaxMissingHostShare float64 // held if share of previous hosts missing from current > this; default 0.20 when <= 0
	Partial             bool    // add/update only: no guard and no resolving of absent findings
}

// Outcome is the classification of an import against previous state.
type Outcome struct {
	Held             bool
	MissingHostShare float64
	StillOpen        []string // previous open finding IDs matched in current
	New              []string // current IDs not seen before
	Resolved         []string // previous open finding IDs absent from current
	Reopened         []string // current IDs that match a previously resolved finding
}

const defaultMaxMissingHostShare = 0.20

// Reconcile applies the CrowdStrike current-state rule (ADR 0010).
func Reconcile(prev []FindingState, prevHosts map[string]bool, current []IncomingFinding, currentHosts map[string]bool, opts ReconcileOptions) Outcome {
	threshold := opts.MaxMissingHostShare
	if threshold <= 0 {
		threshold = defaultMaxMissingHostShare
	}

	if !opts.Partial && len(prevHosts) > 0 {
		missing := 0
		for host := range prevHosts {
			if !currentHosts[host] {
				missing++
			}
		}
		share := float64(missing) / float64(len(prevHosts))
		if share > threshold {
			return Outcome{Held: true, MissingHostShare: share}
		}
	}

	// First previous finding for each key wins.
	openByKey := make(map[string]FindingState)
	resolvedByKey := make(map[string]FindingState)
	for _, f := range prev {
		switch f.Status {
		case "open":
			if _, ok := openByKey[f.Key]; !ok {
				openByKey[f.Key] = f
			}
		case "resolved":
			if _, ok := resolvedByKey[f.Key]; !ok {
				resolvedByKey[f.Key] = f
			}
		}
	}

	currentKeys := make(map[string]bool, len(current))
	for _, f := range current {
		currentKeys[f.Key] = true
	}

	var out Outcome
	consumedOpen := make(map[string]bool)
	consumedResolved := make(map[string]bool)
	for _, f := range current {
		if p, ok := openByKey[f.Key]; ok && !consumedOpen[f.Key] {
			consumedOpen[f.Key] = true
			out.StillOpen = append(out.StillOpen, p.ID)
			continue
		}
		if _, ok := resolvedByKey[f.Key]; ok && !consumedResolved[f.Key] {
			consumedResolved[f.Key] = true
			out.Reopened = append(out.Reopened, f.ID)
			continue
		}
		out.New = append(out.New, f.ID)
	}

	if !opts.Partial {
		for _, f := range prev {
			if f.Status != "open" {
				continue
			}
			if currentKeys[f.Key] {
				continue
			}
			out.Resolved = append(out.Resolved, f.ID)
		}
	}

	return out
}
