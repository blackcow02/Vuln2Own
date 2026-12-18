package imports

import (
	"reflect"
	"testing"
)

func TestReconcile(t *testing.T) {
	tests := []struct {
		name         string
		prev         []FindingState
		prevHosts    map[string]bool
		current      []IncomingFinding
		currentHosts map[string]bool
		opts         ReconcileOptions
		want         Outcome
	}{
		{
			name:         "empty previous state",
			prev:         nil,
			prevHosts:    nil,
			current:      []IncomingFinding{{ID: "c1", Key: "k1", Host: "h1"}},
			currentHosts: map[string]bool{"h1": true},
			want: Outcome{
				New: []string{"c1"},
			},
		},
		{
			name: "still open",
			prev: []FindingState{
				{ID: "p1", Key: "k1", Host: "h1", Status: "open"},
			},
			prevHosts:    map[string]bool{"h1": true},
			current:      []IncomingFinding{{ID: "c1", Key: "k1", Host: "h1"}},
			currentHosts: map[string]bool{"h1": true},
			want: Outcome{
				StillOpen: []string{"p1"},
			},
		},
		{
			name: "new finding",
			prev: []FindingState{
				{ID: "p1", Key: "k1", Host: "h1", Status: "open"},
			},
			prevHosts: map[string]bool{"h1": true},
			current: []IncomingFinding{
				{ID: "c1", Key: "k1", Host: "h1"},
				{ID: "c2", Key: "k2", Host: "h1"},
			},
			currentHosts: map[string]bool{"h1": true},
			want: Outcome{
				StillOpen: []string{"p1"},
				New:       []string{"c2"},
			},
		},
		{
			name: "resolved even when host is missing",
			prev: []FindingState{
				{ID: "p1", Key: "k1", Host: "h1", Status: "open"},
			},
			prevHosts:    map[string]bool{"h1": true, "h2": true, "h3": true, "h4": true, "h5": true},
			current:      nil,
			currentHosts: map[string]bool{"h2": true, "h3": true, "h4": true, "h5": true},
			want: Outcome{
				Resolved: []string{"p1"},
			},
		},
		{
			name: "reopened",
			prev: []FindingState{
				{ID: "p1", Key: "k1", Host: "h1", Status: "resolved"},
			},
			prevHosts:    map[string]bool{"h1": true},
			current:      []IncomingFinding{{ID: "c1", Key: "k1", Host: "h1"}},
			currentHosts: map[string]bool{"h1": true},
			want: Outcome{
				Reopened: []string{"c1"},
			},
		},
		{
			name: "resolved findings with no match stay resolved and are not reported",
			prev: []FindingState{
				{ID: "p1", Key: "k1", Host: "h1", Status: "resolved"},
				{ID: "p2", Key: "k2", Host: "h1", Status: "open"},
			},
			prevHosts:    map[string]bool{"h1": true},
			current:      []IncomingFinding{{ID: "c2", Key: "k2", Host: "h1"}},
			currentHosts: map[string]bool{"h1": true},
			want: Outcome{
				StillOpen: []string{"p2"},
			},
		},
		{
			name: "held import when more than 20% of hosts missing",
			prev: []FindingState{
				{ID: "p1", Key: "k1", Host: "h1", Status: "open"},
			},
			prevHosts: map[string]bool{
				"h1": true, "h2": true, "h3": true, "h4": true,
			},
			current: []IncomingFinding{{ID: "c1", Key: "k1", Host: "h1"}},
			currentHosts: map[string]bool{
				"h1": true, "h2": true, "h3": true,
			},
			want: Outcome{
				Held:             true,
				MissingHostShare: 0.25,
			},
		},
		{
			name: "exactly 20% missing is not held",
			prev: []FindingState{
				{ID: "p1", Key: "k1", Host: "h1", Status: "open"},
			},
			prevHosts: map[string]bool{
				"h1": true, "h2": true, "h3": true, "h4": true, "h5": true,
			},
			current: []IncomingFinding{{ID: "c1", Key: "k1", Host: "h1"}},
			currentHosts: map[string]bool{
				"h1": true, "h2": true, "h3": true, "h4": true,
			},
			opts: ReconcileOptions{MaxMissingHostShare: 0},
			want: Outcome{
				StillOpen: []string{"p1"},
			},
		},
		{
			name: "default threshold when option is zero holds at 75% missing",
			prev: []FindingState{
				{ID: "p1", Key: "k1", Host: "h1", Status: "open"},
			},
			prevHosts: map[string]bool{
				"h1": true, "h2": true, "h3": true, "h4": true,
			},
			current: []IncomingFinding{{ID: "c1", Key: "k1", Host: "h1"}},
			currentHosts: map[string]bool{
				"h1": true,
			},
			opts: ReconcileOptions{MaxMissingHostShare: 0},
			want: Outcome{
				Held:             true,
				MissingHostShare: 0.75,
			},
		},
		{
			name: "held outcome has empty slices",
			prev: []FindingState{
				{ID: "p1", Key: "k1", Host: "h1", Status: "open"},
			},
			prevHosts: map[string]bool{"h1": true, "h2": true, "h3": true, "h4": true},
			current: []IncomingFinding{
				{ID: "c1", Key: "k1", Host: "h1"},
				{ID: "c2", Key: "k2", Host: "h2"},
			},
			currentHosts: map[string]bool{"h1": true, "h2": true, "h3": true},
			want: Outcome{
				Held:             true,
				MissingHostShare: 0.25,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Reconcile(tt.prev, tt.prevHosts, tt.current, tt.currentHosts, tt.opts)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Reconcile() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestReconcilePartialAddsAndUpdatesOnly(t *testing.T) {
	prev := []FindingState{{ID: "f1", Key: "k1", Host: "h1", Status: "open"}, {ID: "f2", Key: "k2", Host: "h1", Status: "resolved"}}
	prevHosts := map[string]bool{"h1": true, "h2": true}
	current := []IncomingFinding{{ID: "f1", Key: "k1", Host: "h1"}, {ID: "f3", Key: "k3", Host: "h1"}, {ID: "f2b", Key: "k2", Host: "h1"}}
	currentHosts := map[string]bool{"h1": true} // h2 missing -> would trip guard in complete mode
	out := Reconcile(prev, prevHosts, current, currentHosts, ReconcileOptions{ImportID: "imp", Partial: true})
	if out.Held {
		t.Fatalf("partial reconcile should not hold: %+v", out)
	}
	if len(out.Resolved) != 0 {
		t.Fatalf("partial reconcile resolved %v, want none", out.Resolved)
	}
	if len(out.StillOpen) != 1 || out.StillOpen[0] != "f1" {
		t.Fatalf("still open = %v", out.StillOpen)
	}
	if len(out.New) != 1 || out.New[0] != "f3" {
		t.Fatalf("new = %v", out.New)
	}
	if len(out.Reopened) != 1 || out.Reopened[0] != "f2b" {
		t.Fatalf("reopened = %v", out.Reopened)
	}
}
