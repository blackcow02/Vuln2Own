// Command gensynth generates the synthetic world from one master file
// (data/synthetic/master.yaml). The outputs (CMDB, directory, deploy log,
// tickets, image labels) are deterministic and safe to commit.
package main

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// World is the master synthetic world.
type World struct {
	Teams       []Team      `yaml:"teams"`
	People      []Person    `yaml:"people"`
	Hosts       []Host      `yaml:"hosts"`
	Images      []Image     `yaml:"images"`
	Deploys     []Deploy    `yaml:"deploys"`
	Tickets     []Ticket    `yaml:"tickets"`
	CrowdStrike CrowdStrike `yaml:"crowdstrike"`
}

// CrowdStrike describes the synthetic KEV-format exports.
type CrowdStrike struct {
	Exports         []CSExport `yaml:"exports"`
	Vulnerabilities []CSVuln   `yaml:"vulnerabilities"`
}

// CSExport is one dated export file.
type CSExport struct {
	Date      string   `yaml:"date"`
	Suffix    string   `yaml:"suffix"`
	OnlyHosts []string `yaml:"only_hosts"`
}

// CSVuln is one host vulnerability row in the KEV export layout.
type CSVuln struct {
	Host             string   `yaml:"host"`
	CVE              string   `yaml:"cve"`
	Product          string   `yaml:"product"`
	Severity         string   `yaml:"severity"`
	Remediation      string   `yaml:"remediation"`
	ExploitStatus    string   `yaml:"exploit_status"`
	Confidence       string   `yaml:"confidence"`
	AssetCriticality string   `yaml:"asset_criticality"`
	FirstSeen        string   `yaml:"first_seen"`
	LastSeen         string   `yaml:"last_seen"`
	AbsentIn         []string `yaml:"absent_in"`
}

// Team is an owning team.
type Team struct {
	Name    string `yaml:"name"`
	Contact string `yaml:"contact"`
}

// Person is a directory entry.
type Person struct {
	Name   string `yaml:"name"`
	Email  string `yaml:"email"`
	Team   string `yaml:"team"`
	Title  string `yaml:"title"`
	Status string `yaml:"status"` // active | departed | disabled
}

// Host is a server CMDB record.
type Host struct {
	Hostname       string `yaml:"hostname"`
	IP             string `yaml:"ip"`
	Team           string `yaml:"team"`
	Service        string `yaml:"service"`
	Environment    string `yaml:"environment"`
	CMDBOwner      string `yaml:"cmdb_owner"`
	CMDBOwnerEmail string `yaml:"cmdb_owner_email"`
}

// Image is a container image with metadata labels.
type Image struct {
	Ref     string            `yaml:"ref"`
	Service string            `yaml:"service"`
	Team    string            `yaml:"team"`
	Labels  map[string]string `yaml:"labels"`
}

// Deploy is one deploy-log entry.
type Deploy struct {
	At      string `yaml:"at"`
	Service string `yaml:"service"`
	Image   string `yaml:"image"`
	Digest  string `yaml:"digest"`
	Host    string `yaml:"host"`
}

// Ticket is a past ticket used as owner evidence.
type Ticket struct {
	ID       string `yaml:"id"`
	OpenedAt string `yaml:"opened_at"`
	Team     string `yaml:"team"`
	Target   string `yaml:"target"`
	Summary  string `yaml:"summary"`
	Status   string `yaml:"status"`
}

type imageLabels struct {
	Ref     string            `json:"ref"`
	Service string            `json:"service"`
	Team    string            `json:"team"`
	Labels  map[string]string `json:"labels"`
}

func main() {
	master := flag.String("master", "data/synthetic/master.yaml", "path to the master file")
	out := flag.String("out", "data/synthetic", "directory for generated files")
	flag.Parse()

	if err := run(*master, *out); err != nil {
		fmt.Fprintf(os.Stderr, "gensynth: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "gensynth: wrote synthetic world to %s\n", *out)
}

func run(masterPath, outDir string) error {
	w, err := Load(masterPath)
	if err != nil {
		return err
	}
	if err := Validate(w); err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	if err := writeCMDB(filepath.Join(outDir, "cmdb.csv"), w.Hosts); err != nil {
		return err
	}
	if err := writeDirectory(filepath.Join(outDir, "directory.csv"), w.People); err != nil {
		return err
	}
	if err := writeDeploys(filepath.Join(outDir, "deploys.csv"), w.Deploys); err != nil {
		return err
	}
	if err := writeTickets(filepath.Join(outDir, "tickets.csv"), w.Tickets); err != nil {
		return err
	}
	if err := writeImageLabels(filepath.Join(outDir, "image-labels.json"), w.Images); err != nil {
		return err
	}
	return writeCrowdStrike(outDir, w.CrowdStrike)
}

// Load reads and decodes the master file.
func Load(path string) (World, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return World{}, fmt.Errorf("read master: %w", err)
	}
	var w World
	if err := yaml.Unmarshal(data, &w); err != nil {
		return World{}, fmt.Errorf("parse master: %w", err)
	}
	return w, nil
}

// Validate checks that the master world is internally consistent.
func Validate(w World) error {
	teams := map[string]bool{}
	for _, t := range w.Teams {
		if t.Name == "" {
			return fmt.Errorf("team with empty name")
		}
		teams[t.Name] = true
	}
	emails := map[string]bool{}
	for _, p := range w.People {
		if p.Email == "" {
			return fmt.Errorf("person %q has no email", p.Name)
		}
		if !teams[p.Team] {
			return fmt.Errorf("person %s: unknown team %q", p.Email, p.Team)
		}
		emails[p.Email] = true
	}
	hosts := map[string]bool{}
	services := map[string]bool{}
	for _, h := range w.Hosts {
		if h.Hostname == "" {
			return fmt.Errorf("host with empty hostname")
		}
		if hosts[h.Hostname] {
			return fmt.Errorf("duplicate host %q", h.Hostname)
		}
		hosts[h.Hostname] = true
		if h.Service != "" {
			services[h.Service] = true
		}
		if h.Team != "" && !teams[h.Team] {
			return fmt.Errorf("host %s: unknown team %q", h.Hostname, h.Team)
		}
		if h.CMDBOwnerEmail != "" && !emails[h.CMDBOwnerEmail] {
			return fmt.Errorf("host %s: CMDB owner %s not in directory", h.Hostname, h.CMDBOwnerEmail)
		}
	}
	images := map[string]bool{}
	for _, img := range w.Images {
		if img.Ref == "" {
			return fmt.Errorf("image with empty ref")
		}
		images[img.Ref] = true
		if !teams[img.Team] {
			return fmt.Errorf("image %s: unknown team %q", img.Ref, img.Team)
		}
	}
	for _, d := range w.Deploys {
		if !images[d.Image] {
			return fmt.Errorf("deploy %s: unknown image %q", d.At, d.Image)
		}
		if !hosts[d.Host] {
			return fmt.Errorf("deploy %s: unknown host %q", d.At, d.Host)
		}
		if !services[d.Service] {
			return fmt.Errorf("deploy %s: unknown service %q", d.At, d.Service)
		}
	}
	for _, tk := range w.Tickets {
		if !teams[tk.Team] {
			return fmt.Errorf("ticket %s: unknown team %q", tk.ID, tk.Team)
		}
	}
	for _, exp := range w.CrowdStrike.Exports {
		if _, err := time.Parse("2006-01-02", exp.Date); err != nil {
			return fmt.Errorf("crowdstrike export: bad date %q", exp.Date)
		}
	}
	for _, v := range w.CrowdStrike.Vulnerabilities {
		if v.Host == "" || v.CVE == "" || v.Product == "" {
			return fmt.Errorf("crowdstrike vulnerability missing host, cve or product")
		}
		if _, err := time.Parse("2006-01-02", v.FirstSeen); err != nil {
			return fmt.Errorf("crowdstrike %s %s: bad first_seen %q", v.Host, v.CVE, v.FirstSeen)
		}
		if _, err := time.Parse("2006-01-02", v.LastSeen); err != nil {
			return fmt.Errorf("crowdstrike %s %s: bad last_seen %q", v.Host, v.CVE, v.LastSeen)
		}
		for _, d := range v.AbsentIn {
			if _, err := time.Parse("2006-01-02", d); err != nil {
				return fmt.Errorf("crowdstrike %s %s: bad absent_in date %q", v.Host, v.CVE, d)
			}
		}
	}
	return nil
}

// writeCrowdStrike writes the synthetic CrowdStrike KEV-format exports using
// the same column layout as a Falcon Spotlight KEV CSV export (with a UTF-8
// BOM, as the real exports have).
func writeCrowdStrike(outDir string, cs CrowdStrike) error {
	header := []string{
		"Hostname", "Asset criticality", "Vulnerability ID", "ExPRT rating",
		"CVSS severity", "Exploit status", "Remediation",
		"Vulnerable product versions", "Vulnerability confidence", "Days open",
	}
	for _, exp := range cs.Exports {
		expDate, err := time.Parse("2006-01-02", exp.Date)
		if err != nil {
			return err
		}
		only := map[string]bool{}
		for _, h := range exp.OnlyHosts {
			only[h] = true
		}
		name := "crowdstrike-" + exp.Date + exp.Suffix + ".csv"
		f, err := os.Create(filepath.Join(outDir, name))
		if err != nil {
			return err
		}
		// UTF-8 BOM, matching the real CrowdStrike export.
		if _, err := f.WriteString("\uFEFF"); err != nil {
			f.Close()
			return err
		}
		w := csv.NewWriter(f)
		if err := w.Write(header); err != nil {
			f.Close()
			return err
		}
		for _, v := range cs.Vulnerabilities {
			first, _ := time.Parse("2006-01-02", v.FirstSeen)
			last, _ := time.Parse("2006-01-02", v.LastSeen)
			if expDate.Before(first) || expDate.After(last) {
				continue
			}
			if containsDate(v.AbsentIn, exp.Date) {
				continue
			}
			if len(only) > 0 && !only[v.Host] {
				continue
			}
			expt := "High"
			if strings.Contains(strings.ToLower(v.ExploitStatus), "actively") {
				expt = "Critical"
			}
			days := int(expDate.Sub(first).Hours() / 24)
			row := []string{
				v.Host, v.AssetCriticality, v.CVE, expt, v.Severity,
				v.ExploitStatus, v.Remediation, v.Product, v.Confidence,
				fmt.Sprintf("%d days", days),
			}
			if err := w.Write(row); err != nil {
				f.Close()
				return err
			}
		}
		w.Flush()
		if err := w.Error(); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}

func containsDate(dates []string, d string) bool {
	for _, x := range dates {
		if x == d {
			return true
		}
	}
	return false
}

func writeCSV(path string, header []string, rows [][]string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	if err := w.Write(header); err != nil {
		return err
	}
	if err := w.WriteAll(rows); err != nil {
		return err
	}
	return w.Error()
}

func writeCMDB(path string, hosts []Host) error {
	rows := make([][]string, 0, len(hosts))
	for _, h := range hosts {
		rows = append(rows, []string{h.Hostname, h.IP, h.Team, h.Service, h.Environment, h.CMDBOwner, h.CMDBOwnerEmail})
	}
	return writeCSV(path, []string{"hostname", "ip", "team", "service", "environment", "owner_name", "owner_email"}, rows)
}

func writeDirectory(path string, people []Person) error {
	rows := make([][]string, 0, len(people))
	for _, p := range people {
		rows = append(rows, []string{p.Name, p.Email, p.Team, p.Title, p.Status})
	}
	return writeCSV(path, []string{"name", "email", "team", "title", "status"}, rows)
}

func writeDeploys(path string, deploys []Deploy) error {
	rows := make([][]string, 0, len(deploys))
	for _, d := range deploys {
		rows = append(rows, []string{d.At, d.Service, d.Image, d.Digest, d.Host})
	}
	return writeCSV(path, []string{"at", "service", "image", "digest", "host"}, rows)
}

func writeTickets(path string, tickets []Ticket) error {
	rows := make([][]string, 0, len(tickets))
	for _, t := range tickets {
		rows = append(rows, []string{t.ID, t.OpenedAt, t.Team, t.Target, t.Summary, t.Status})
	}
	return writeCSV(path, []string{"id", "opened_at", "team", "target", "summary", "status"}, rows)
}

func writeImageLabels(path string, images []Image) error {
	out := make([]imageLabels, 0, len(images))
	for _, img := range images {
		out = append(out, imageLabels{Ref: img.Ref, Service: img.Service, Team: img.Team, Labels: img.Labels})
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
