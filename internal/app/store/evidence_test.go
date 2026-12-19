package store

import (
	"context"
	"testing"

	"github.com/blackcow02/vuln2own/internal/core"
)

func TestReplaceEvidencePerCaseIDs(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	for _, id := range []string{"c1", "c2"} {
		if err := st.CreateCase(ctx, core.Case{ID: id, Title: id, Status: "open", Severity: core.SeverityHigh, Resource: "r"}); err != nil {
			t.Fatal(err)
		}
	}
	// Each case's evidence IDs start at ev-1; they must not collide across cases.
	for _, id := range []string{"c1", "c2"} {
		if err := st.ReplaceEvidence(ctx, id, []core.Evidence{
			{ID: "ev-1", Kind: "cmdb", Detail: "d1", Value: "v1"},
			{ID: "ev-2", Kind: "deploy", Detail: "d2", Value: "v2"},
		}); err != nil {
			t.Fatalf("replace evidence %s: %v", id, err)
		}
	}
	got, err := st.ListEvidence(ctx, "c2")
	if err != nil || len(got) != 2 {
		t.Fatalf("c2 evidence = %+v, err=%v", got, err)
	}
	// Replacing again for one case does not touch the other.
	if err := st.ReplaceEvidence(ctx, "c1", []core.Evidence{{ID: "ev-1", Kind: "k", Detail: "d", Value: "v"}}); err != nil {
		t.Fatalf("replace c1 again: %v", err)
	}
	if got, _ := st.ListEvidence(ctx, "c2"); len(got) != 2 {
		t.Fatalf("c2 evidence after c1 replace = %d, want 2", len(got))
	}
	if got, _ := st.ListEvidence(ctx, "c1"); len(got) != 1 {
		t.Fatalf("c1 evidence = %d, want 1", len(got))
	}
}
