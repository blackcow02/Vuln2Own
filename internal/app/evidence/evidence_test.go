package evidence

import (
	"strconv"
	"strings"
	"testing"

	"github.com/blackcow02/vuln2own/internal/core"
)

const syntheticDir = "../../../data/synthetic"

func loadTestWorld(t *testing.T) *World {
	t.Helper()
	w, err := LoadWorld(syntheticDir)
	if err != nil {
		t.Fatalf("LoadWorld: %v", err)
	}
	return w
}

func TestLoadWorld(t *testing.T) {
	w := loadTestWorld(t)

	if got, want := len(w.Hosts), 13; got != want {
		t.Errorf("Hosts = %d, want %d", got, want)
	}
	if got, want := len(w.People), 13; got != want {
		t.Errorf("People = %d, want %d", got, want)
	}
	if got, want := len(w.Deploys), 10; got != want {
		t.Errorf("Deploys = %d, want %d", got, want)
	}
	if got, want := len(w.Tickets), 5; got != want {
		t.Errorf("Tickets = %d, want %d", got, want)
	}
	if got, want := len(w.Images), 6; got != want {
		t.Errorf("Images = %d, want %d", got, want)
	}

	h, ok := w.Hosts["hr-app-02"]
	if !ok {
		t.Fatal("missing host hr-app-02")
	}
	if h.OwnerName != "D. Novak" || h.OwnerEmail != "dnovak@demo.com" || h.Team != "HR Systems" {
		t.Errorf("unexpected hr-app-02: %+v", h)
	}

	p, ok := w.People["dnovak@demo.com"]
	if !ok || p.Status != "departed" {
		t.Errorf("unexpected dnovak: %+v (ok=%v)", p, ok)
	}

	img, ok := w.Images["node:14"]
	if !ok || img.Service != "hr-portal" || img.Labels["exposure"] != "public" {
		t.Errorf("unexpected node:14: %+v (ok=%v)", img, ok)
	}

	// Deploy order is input order.
	if w.Deploys[0].Host != "hr-app-02" || w.Deploys[1].Host != "hr-app-03" {
		t.Errorf("deploy order wrong: %+v, %+v", w.Deploys[0], w.Deploys[1])
	}
}

func TestGatherServerCase(t *testing.T) {
	w := loadTestWorld(t)
	ev := w.Gather(CaseFacts{
		Asset: "hr-app-02",
		Findings: []core.Finding{{
			ID:           "f-1",
			ResourceType: core.ResourceServer,
			Asset:        "hr-app-02",
			Severity:     core.SeverityHigh,
		}},
	})

	byKind := map[string][]core.Evidence{}
	for _, e := range ev {
		byKind[e.Kind] = append(byKind[e.Kind], e)
	}

	if len(byKind["cmdb"]) != 1 || !strings.Contains(byKind["cmdb"][0].Detail, "D. Novak") {
		t.Errorf("cmdb evidence = %+v, want D. Novak", byKind["cmdb"])
	}
	if len(byKind["directory"]) != 1 || byKind["directory"][0].Value != "status=departed" {
		t.Errorf("directory evidence = %+v, want status=departed", byKind["directory"])
	}
	if len(byKind["naming"]) != 1 || byKind["naming"][0].Value != "prefix=hr;team=HR Systems" {
		t.Errorf("naming evidence = %+v, want HR Systems", byKind["naming"])
	}
	if len(byKind["ticket"]) != 1 || byKind["ticket"][0].Value != "HR-1042 open HR Systems" {
		t.Errorf("ticket evidence = %+v, want HR-1042", byKind["ticket"])
	}
	if len(byKind["deploy"]) != 0 || len(byKind["image_labels"]) != 0 {
		t.Errorf("unexpected deploy/image evidence for server-only case: %+v", ev)
	}
}

func TestGatherContainerCase(t *testing.T) {
	w := loadTestWorld(t)
	ev := w.Gather(CaseFacts{
		Asset: "node:14",
		Findings: []core.Finding{{
			ID:           "f-2",
			ResourceType: core.ResourceContainer,
			Asset:        "node:14",
			Severity:     core.SeverityHigh,
		}},
	})

	byKind := map[string][]core.Evidence{}
	for _, e := range ev {
		byKind[e.Kind] = append(byKind[e.Kind], e)
	}

	if len(byKind["image_labels"]) != 1 {
		t.Fatalf("image_labels = %+v, want 1", byKind["image_labels"])
	}
	wantLabels := "environment=prod;exposure=public;service=hr-portal;team=HR Systems;tier=web"
	if byKind["image_labels"][0].Value != wantLabels {
		t.Errorf("image_labels value = %q, want %q", byKind["image_labels"][0].Value, wantLabels)
	}

	if len(byKind["deploy"]) != 2 {
		t.Fatalf("deploy = %+v, want 2", byKind["deploy"])
	}
	if !strings.Contains(byKind["deploy"][0].Value, "hr-app-02") ||
		!strings.Contains(byKind["deploy"][1].Value, "hr-app-03") {
		t.Errorf("deploy hosts wrong: %+v", byKind["deploy"])
	}

	if len(byKind["cmdb"]) != 2 {
		t.Errorf("cmdb = %+v, want 2", byKind["cmdb"])
	}
	// Both hosts map to HR Systems, so the naming item dedupes to one.
	if len(byKind["naming"]) != 1 {
		t.Errorf("naming = %+v, want 1 after dedupe", byKind["naming"])
	}
	if len(byKind["ticket"]) != 1 || byKind["ticket"][0].Value != "HR-1042 open HR Systems" {
		t.Errorf("ticket = %+v, want HR-1042", byKind["ticket"])
	}
}

func TestGatherSequentialIDsAndNoDuplicates(t *testing.T) {
	w := loadTestWorld(t)
	ev := w.Gather(CaseFacts{
		Asset: "hr-app-02",
		Findings: []core.Finding{
			{ResourceType: core.ResourceServer, Asset: "hr-app-02"},
			{ResourceType: core.ResourceServer, Asset: "hr-app-02"},
			{ResourceType: core.ResourceContainer, Asset: "node:14"},
		},
	})
	if len(ev) == 0 {
		t.Fatal("expected evidence")
	}
	seen := map[string]bool{}
	for i, e := range ev {
		wantID := "ev-" + strconv.Itoa(i+1)
		if e.ID != wantID {
			t.Errorf("evidence[%d].ID = %q, want %q", i, e.ID, wantID)
		}
		key := e.Kind + "|" + e.Detail + "|" + e.Value
		if seen[key] {
			t.Errorf("duplicate evidence: %+v", e)
		}
		seen[key] = true
	}
}

func TestGatherUnknownAsset(t *testing.T) {
	w := loadTestWorld(t)
	ev := w.Gather(CaseFacts{
		Asset: "no-such-asset",
		Findings: []core.Finding{{
			ResourceType: core.ResourceServer,
			Asset:        "no-such-asset",
		}},
	})
	if len(ev) != 0 {
		t.Errorf("expected empty evidence, got %+v", ev)
	}
}
