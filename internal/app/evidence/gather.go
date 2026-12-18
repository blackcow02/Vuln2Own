package evidence

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/blackcow02/vuln2own/internal/core"
)

// CaseFacts describes the case being judged.
type CaseFacts struct {
	Asset    string // primary resource: hostname or image ref
	Findings []core.Finding
	CVE      string
	Package  string
	Severity core.Severity
}

// prefixTeams maps a hostname's leading segment to its team.
var prefixTeams = map[string]string{
	"hr":     "HR Systems",
	"data":   "Data",
	"pay":    "Payments",
	"plat":   "Platform",
	"portal": "Customer Portal",
	"fin":    "Finance Ops",
}

// Gather returns the evidence items for a case, with sequential ids ev-1, ev-2, ...
// Kinds: "cmdb", "directory", "deploy", "ticket", "image_labels", "naming".
func (w *World) Gather(facts CaseFacts) []core.Evidence {
	w.mu.RLock()
	defer w.mu.RUnlock()
	hosts := make(map[string]bool)
	images := make(map[string]bool)

	for _, f := range facts.Findings {
		switch f.ResourceType {
		case core.ResourceServer:
			if f.Asset != "" {
				hosts[f.Asset] = true
			}
		case core.ResourceContainer:
			if f.Asset != "" {
				images[f.Asset] = true
			}
		}
	}
	if facts.Asset != "" {
		if _, ok := w.Hosts[facts.Asset]; ok {
			hosts[facts.Asset] = true
		}
		if _, ok := w.Images[facts.Asset]; ok {
			images[facts.Asset] = true
		}
	}

	var out []core.Evidence
	seen := make(map[string]bool)
	add := func(kind, detail, value string) {
		key := kind + "\x00" + detail + "\x00" + value
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, core.Evidence{
			ID:     fmt.Sprintf("ev-%d", len(out)+1),
			Kind:   kind,
			Detail: detail,
			Value:  value,
		})
	}

	// Images, sorted.
	imageList := sortedKeys(images)
	for _, ref := range imageList {
		if img, ok := w.Images[ref]; ok {
			add("image_labels",
				fmt.Sprintf("image metadata labels for %s", ref),
				formatLabels(img.Labels))
		}
		for _, d := range w.Deploys {
			if d.Image != ref {
				continue
			}
			at := d.At.UTC().Format(time.RFC3339)
			add("deploy",
				fmt.Sprintf("%s deployed to %s at %s for service %s", d.Image, d.Host, at, d.Service),
				fmt.Sprintf("%s on %s at %s", d.Image, d.Host, at))
			if d.Host != "" {
				hosts[d.Host] = true
			}
		}
	}

	// Hosts, sorted (including hosts discovered via deploys above).
	hostList := sortedKeys(hosts)
	for _, hostname := range hostList {
		h, ok := w.Hosts[hostname]
		if !ok {
			continue
		}
		if len(h.Teams) > 1 {
			teamsList := strings.Join(h.Teams, ", ")
			add("cmdb",
				fmt.Sprintf("CMDB record for %s with owner %s, teams %s, service %s, environment %s",
					h.Hostname, h.OwnerName, teamsList, h.Service, h.Environment),
				fmt.Sprintf("owner=%s;teams=%s;service=%s;env=%s",
					h.OwnerEmail, teamsList, h.Service, h.Environment))
		} else {
			add("cmdb",
				fmt.Sprintf("CMDB record for %s with owner %s, team %s, service %s, environment %s",
					h.Hostname, h.OwnerName, h.Team, h.Service, h.Environment),
				fmt.Sprintf("owner=%s;team=%s;service=%s;env=%s",
					h.OwnerEmail, h.Team, h.Service, h.Environment))
		}
		if h.OwnerEmail != "" {
			if p, ok := w.People[strings.ToLower(h.OwnerEmail)]; ok {
				add("directory",
					fmt.Sprintf("directory status for %s (%s): %s", p.Name, p.Email, p.Status),
					fmt.Sprintf("status=%s", p.Status))
			}
		}
		if idx := strings.IndexByte(h.Hostname, '-'); idx > 0 {
			prefix := h.Hostname[:idx]
			if team, ok := prefixTeams[prefix]; ok {
				add("naming",
					fmt.Sprintf("hostname prefix %q maps to team %s", prefix, team),
					fmt.Sprintf("prefix=%s;team=%s", prefix, team))
			}
		}
	}

	// Tickets in input order.
	for _, t := range w.Tickets {
		if t.Target == "" {
			continue
		}
		if !hosts[t.Target] && !images[t.Target] {
			continue
		}
		add("ticket",
			fmt.Sprintf("ticket %s: %s (status %s, team %s)", t.ID, t.Summary, t.Status, t.Team),
			fmt.Sprintf("%s %s %s", t.ID, t.Status, t.Team))
	}

	return out
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func formatLabels(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+labels[k])
	}
	return strings.Join(parts, ";")
}
