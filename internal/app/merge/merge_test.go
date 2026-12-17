package merge

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/blackcow02/vuln2own/internal/core"
	"github.com/blackcow02/vuln2own/prompts"
)

func TestNormalizeAsset(t *testing.T) {
	tests := []struct {
		name string
		rt   core.ResourceType
		in   string
		want string
	}{
		{name: "lowercase and trim", rt: core.ResourceServer, in: "  Web-01.Example.COM \t", want: "web-01.example.com"},
		{name: "already normalized", rt: core.ResourceContainer, in: "ghcr.io/acme/app:1.2.3", want: "ghcr.io/acme/app:1.2.3"},
		{name: "empty", rt: core.ResourceServer, in: "   ", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeAsset(tt.rt, tt.in); got != tt.want {
				t.Fatalf("NormalizeAsset(%q, %q) = %q, want %q", tt.rt, tt.in, got, tt.want)
			}
		})
	}
}

func TestNormalizePackage(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "lowercase and trim", in: "  OpenSSL-Libs ", want: "openssl-libs"},
		{name: "already normalized", in: "libssl1.1", want: "libssl1.1"},
		{name: "empty", in: "", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizePackage(tt.in); got != tt.want {
				t.Fatalf("NormalizePackage(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestExactKey(t *testing.T) {
	tests := []struct {
		name string
		in   core.Finding
		want string
	}{
		{
			name: "normalizes asset package and cve",
			in: core.Finding{
				ResourceType: core.ResourceServer,
				Asset:        "  WEB-01.Example.com ",
				Package:      " OpenSSL ",
				CVE:          " cve-2026-0001 ",
			},
			want: "web-01.example.com|openssl|CVE-2026-0001",
		},
		{
			name: "empty cve returns empty key",
			in: core.Finding{
				ResourceType: core.ResourceServer,
				Asset:        "web-01",
				Package:      "openssl",
				CVE:          "",
			},
			want: "",
		},
		{
			name: "whitespace cve returns empty key",
			in: core.Finding{
				ResourceType: core.ResourceServer,
				Asset:        "web-01",
				Package:      "openssl",
				CVE:          "   ",
			},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ExactKey(tt.in); got != tt.want {
				t.Fatalf("ExactKey(%+v) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestExactMerge(t *testing.T) {
	tests := []struct {
		name          string
		existing      []core.Finding
		incoming      []core.Finding
		wantMatched   map[string]string
		wantUnmatched []string
	}{
		{
			name: "matches normalized key",
			existing: []core.Finding{
				{ID: "e1", ResourceType: core.ResourceServer, Asset: "WEB-01", Package: "OpenSSL", CVE: "cve-2026-0001"},
			},
			incoming: []core.Finding{
				{ID: "i1", ResourceType: core.ResourceServer, Asset: " web-01 ", Package: "openssl", CVE: "CVE-2026-0001"},
			},
			wantMatched: map[string]string{"i1": "e1"},
		},
		{
			name: "no match on different cve",
			existing: []core.Finding{
				{ID: "e1", ResourceType: core.ResourceServer, Asset: "web-01", Package: "openssl", CVE: "CVE-2026-0001"},
			},
			incoming: []core.Finding{
				{ID: "i1", ResourceType: core.ResourceServer, Asset: "web-01", Package: "openssl", CVE: "CVE-2026-0002"},
			},
			wantMatched:   map[string]string{},
			wantUnmatched: []string{"i1"},
		},
		{
			name: "first existing wins for duplicate key",
			existing: []core.Finding{
				{ID: "e1", ResourceType: core.ResourceServer, Asset: "web-01", Package: "openssl", CVE: "CVE-2026-0001"},
				{ID: "e2", ResourceType: core.ResourceServer, Asset: "WEB-01", Package: "OpenSSL", CVE: "CVE-2026-0001"},
			},
			incoming: []core.Finding{
				{ID: "i1", ResourceType: core.ResourceServer, Asset: "web-01", Package: "openssl", CVE: "CVE-2026-0001"},
			},
			wantMatched: map[string]string{"i1": "e1"},
		},
		{
			name: "empty cve never exact matches and goes to fuzzy",
			existing: []core.Finding{
				{ID: "e1", ResourceType: core.ResourceServer, Asset: "web-01", Package: "openssl", CVE: ""},
			},
			incoming: []core.Finding{
				{ID: "i1", ResourceType: core.ResourceServer, Asset: "web-01", Package: "openssl", CVE: ""},
			},
			wantMatched:   map[string]string{},
			wantUnmatched: []string{"i1"},
		},
		{
			name: "unmatched order preserved",
			existing: []core.Finding{
				{ID: "e1", ResourceType: core.ResourceServer, Asset: "web-01", Package: "openssl", CVE: "CVE-2026-0001"},
			},
			incoming: []core.Finding{
				{ID: "i1", ResourceType: core.ResourceServer, Asset: "web-02", Package: "openssl", CVE: "CVE-2026-0001"},
				{ID: "i2", ResourceType: core.ResourceServer, Asset: "web-01", Package: "openssl", CVE: "CVE-2026-0001"},
				{ID: "i3", ResourceType: core.ResourceServer, Asset: "web-03", Package: "curl", CVE: "CVE-2026-0009"},
				{ID: "i4", ResourceType: core.ResourceServer, Asset: "web-01", Package: "curl", CVE: ""},
			},
			wantMatched:   map[string]string{"i2": "e1"},
			wantUnmatched: []string{"i1", "i3", "i4"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matched, unmatched := ExactMerge(tt.existing, tt.incoming)
			if !reflect.DeepEqual(matched, tt.wantMatched) {
				t.Fatalf("matched = %v, want %v", matched, tt.wantMatched)
			}
			gotIDs := make([]string, len(unmatched))
			for i, f := range unmatched {
				gotIDs[i] = f.ID
			}
			if len(gotIDs) == 0 && len(tt.wantUnmatched) == 0 {
				return
			}
			if !reflect.DeepEqual(gotIDs, tt.wantUnmatched) {
				t.Fatalf("unmatched ids = %v, want %v", gotIDs, tt.wantUnmatched)
			}
		})
	}
}

func TestCandidateFromFinding(t *testing.T) {
	f := core.Finding{
		ID:               "f1",
		Source:           core.SourceCrowdStrike,
		ResourceType:     core.ResourceServer,
		Asset:            "web-01",
		Package:          "openssl",
		InstalledVersion: "1.1.1",
		FixedVersion:     "1.1.1k",
		CVE:              "CVE-2026-0001",
		Severity:         core.SeverityHigh,
	}
	want := Candidate{
		ID:               "f1",
		Asset:            "web-01",
		Package:          "openssl",
		InstalledVersion: "1.1.1",
		FixedVersion:     "1.1.1k",
		CVE:              "CVE-2026-0001",
		Severity:         "high",
		Source:           "crowdstrike",
	}
	if got := CandidateFromFinding(f); got != want {
		t.Fatalf("CandidateFromFinding() = %+v, want %+v", got, want)
	}
}

type fakeCall struct {
	task   string
	system string
	user   string
}

type fakeModel struct {
	replies []prompts.FuzzyMergeOutput
	errs    []error
	calls   []fakeCall
}

func (m *fakeModel) Call(ctx context.Context, task, system, user string, out any) error {
	m.calls = append(m.calls, fakeCall{task: task, system: system, user: user})
	idx := len(m.calls) - 1
	if idx < len(m.errs) && m.errs[idx] != nil {
		return m.errs[idx]
	}
	if idx >= len(m.replies) {
		return errors.New("fake model: no reply for call")
	}
	dest, ok := out.(*prompts.FuzzyMergeOutput)
	if !ok {
		return errors.New("fake model: unexpected out type")
	}
	*dest = m.replies[idx]
	return nil
}

func makeCandidates(n int) []Candidate {
	cs := make([]Candidate, n)
	for i := range cs {
		cs[i] = Candidate{
			ID:      string(rune('a' + i)),
			Asset:   "web-0" + string(rune('1'+i)),
			Package: "openssl",
		}
	}
	return cs
}

func TestFuzzyMergeEmptyInputMakesNoCalls(t *testing.T) {
	m := &fakeModel{}
	res, err := FuzzyMerge(context.Background(), m, nil, 2)
	if err != nil {
		t.Fatalf("FuzzyMerge() error = %v, want nil", err)
	}
	if len(m.calls) != 0 {
		t.Fatalf("calls = %d, want 0", len(m.calls))
	}
	if len(res.Applied) != 0 || len(res.Review) != 0 {
		t.Fatalf("result = %+v, want empty", res)
	}
}

func TestFuzzyMergeBatchingAndSplitting(t *testing.T) {
	cs := makeCandidates(6) // ids a..f
	m := &fakeModel{
		replies: []prompts.FuzzyMergeOutput{
			{Matches: []prompts.FuzzyMatch{
				{IDs: []string{"a", "b"}, Confidence: "HIGH", Reasoning: "same host"},
			}},
			{Matches: []prompts.FuzzyMatch{
				{IDs: []string{"c", "d"}, Confidence: "medium", Reasoning: "maybe same"},
			}},
			{Matches: []prompts.FuzzyMatch{
				{IDs: []string{"e", "f"}, Confidence: "low", Reasoning: "uncertain"},
			}},
		},
	}
	res, err := FuzzyMerge(context.Background(), m, cs, 2)
	if err != nil {
		t.Fatalf("FuzzyMerge() error = %v", err)
	}
	if len(m.calls) != 3 {
		t.Fatalf("calls = %d, want 3", len(m.calls))
	}

	system, err := prompts.Render("fuzzy_merge", nil)
	if err != nil {
		t.Fatalf("render prompt: %v", err)
	}
	wantBatchSizes := []int{2, 2, 2}
	for i, call := range m.calls {
		if call.task != "fuzzy_merge" {
			t.Errorf("call %d task = %q, want fuzzy_merge", i, call.task)
		}
		if call.system != system {
			t.Errorf("call %d system prompt mismatch", i)
		}
		var req struct {
			Candidates []Candidate `json:"candidates"`
		}
		if err := json.Unmarshal([]byte(call.user), &req); err != nil {
			t.Fatalf("call %d user message is not JSON: %v", i, err)
		}
		if len(req.Candidates) != wantBatchSizes[i] {
			t.Errorf("call %d candidates = %d, want %d", i, len(req.Candidates), wantBatchSizes[i])
		}
	}

	wantApplied := []Match{
		{IDs: []string{"a", "b"}, Confidence: "high", Reasoning: "same host"},
	}
	wantReview := []Match{
		{IDs: []string{"c", "d"}, Confidence: "medium", Reasoning: "maybe same"},
		{IDs: []string{"e", "f"}, Confidence: "low", Reasoning: "uncertain"},
	}
	if !reflect.DeepEqual(res.Applied, wantApplied) {
		t.Fatalf("Applied = %+v, want %+v", res.Applied, wantApplied)
	}
	if !reflect.DeepEqual(res.Review, wantReview) {
		t.Fatalf("Review = %+v, want %+v", res.Review, wantReview)
	}
}

func TestFuzzyMergeDefaultBatchSize(t *testing.T) {
	cs := makeCandidates(41)
	m := &fakeModel{
		replies: []prompts.FuzzyMergeOutput{{}, {}},
	}
	if _, err := FuzzyMerge(context.Background(), m, cs, 0); err != nil {
		t.Fatalf("FuzzyMerge() error = %v", err)
	}
	if len(m.calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(m.calls))
	}
	var first struct {
		Candidates []Candidate `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(m.calls[0].user), &first); err != nil {
		t.Fatalf("unmarshal first call: %v", err)
	}
	if len(first.Candidates) != 40 {
		t.Fatalf("first batch = %d candidates, want 40", len(first.Candidates))
	}
}

func TestFuzzyMergeValidationFailurePropagates(t *testing.T) {
	tests := []struct {
		name    string
		reply   prompts.FuzzyMergeOutput
		wantSub string
	}{
		{
			name: "unknown id",
			reply: prompts.FuzzyMergeOutput{
				Matches: []prompts.FuzzyMatch{
					{IDs: []string{"a", "zzz"}, Confidence: "high", Reasoning: "x"},
				},
			},
			wantSub: "not in the batch",
		},
		{
			name: "bad confidence",
			reply: prompts.FuzzyMergeOutput{
				Matches: []prompts.FuzzyMatch{
					{IDs: []string{"a", "b"}, Confidence: "certain", Reasoning: "x"},
				},
			},
			wantSub: "confidence",
		},
		{
			name: "single id match",
			reply: prompts.FuzzyMergeOutput{
				Matches: []prompts.FuzzyMatch{
					{IDs: []string{"a"}, Confidence: "high", Reasoning: "x"},
				},
			},
			wantSub: "at least two",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &fakeModel{replies: []prompts.FuzzyMergeOutput{tt.reply}}
			_, err := FuzzyMerge(context.Background(), m, makeCandidates(2), 2)
			if err == nil {
				t.Fatal("FuzzyMerge() error = nil, want validation error")
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tt.wantSub)
			}
		})
	}
}

func TestFuzzyMergeModelErrorPropagates(t *testing.T) {
	sentinel := errors.New("boom")
	m := &fakeModel{errs: []error{sentinel}}
	_, err := FuzzyMerge(context.Background(), m, makeCandidates(1), 2)
	if !errors.Is(err, sentinel) {
		t.Fatalf("error = %v, want wrapping %v", err, sentinel)
	}
}
