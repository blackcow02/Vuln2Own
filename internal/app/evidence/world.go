// Package evidence loads the synthetic world data and gathers the facts a
// model is allowed to cite when judging a case.
package evidence

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Person is one directory entry.
type Person struct {
	Name, Email, Team, Title, Status string // status: active | departed | disabled
}

// Host is one CMDB record.
type Host struct {
	Hostname, IP, Team, Service, Environment, OwnerName, OwnerEmail string
	Teams []string // all assigned teams; Team is the primary (first) one
}

// Deploy is one deploy log entry.
type Deploy struct {
	At                           time.Time
	Service, Image, Digest, Host string
}

// Ticket is one past ticket.
type Ticket struct {
	ID, OpenedAt, Team, Target, Summary, Status string
}

// ImageLabels is the metadata of one container image.
type ImageLabels struct {
	Ref, Service, Team string
	Labels             map[string]string
}

// World is the loaded synthetic world.
type World struct {
	mu      sync.RWMutex
	Hosts   map[string]Host   // by hostname
	People  map[string]Person // by lowercased email
	Deploys []Deploy
	Tickets []Ticket
	Images  map[string]ImageLabels // by image ref
}

// LoadWorld reads cmdb.csv, directory.csv, deploys.csv, tickets.csv and
// image-labels.json from dir.
func LoadWorld(dir string) (*World, error) {
	w := &World{
		Hosts:  make(map[string]Host),
		People: make(map[string]Person),
		Images: make(map[string]ImageLabels),
	}

	if err := loadCMDB(filepath.Join(dir, "cmdb.csv"), w); err != nil {
		return nil, err
	}
	if err := loadDirectory(filepath.Join(dir, "directory.csv"), w); err != nil {
		return nil, err
	}
	if err := loadDeploys(filepath.Join(dir, "deploys.csv"), w); err != nil {
		return nil, err
	}
	if err := loadTickets(filepath.Join(dir, "tickets.csv"), w); err != nil {
		return nil, err
	}
	if err := loadImages(filepath.Join(dir, "image-labels.json"), w); err != nil {
		return nil, err
	}
	return w, nil
}

func readCSV(path string) ([][]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	return rows, nil
}

func field(row []string, i int) string {
	if i < len(row) {
		return strings.TrimSpace(row[i])
	}
	return ""
}

func loadCMDB(path string, w *World) error {
	rows, err := readCSV(path)
	if err != nil {
		return fmt.Errorf("read cmdb: %w", err)
	}
	for i, row := range rows {
		if i == 0 || len(row) == 0 || strings.TrimSpace(row[0]) == "" {
			continue
		}
		h := Host{
			Hostname:    field(row, 0),
			IP:          field(row, 1),
			Team:        field(row, 2),
			Service:     field(row, 3),
			Environment: field(row, 4),
			OwnerName:   field(row, 5),
			OwnerEmail:  field(row, 6),
		}
		w.Hosts[h.Hostname] = h
	}
	return nil
}

func loadDirectory(path string, w *World) error {
	rows, err := readCSV(path)
	if err != nil {
		return fmt.Errorf("read directory: %w", err)
	}
	for i, row := range rows {
		if i == 0 || len(row) == 0 || strings.TrimSpace(row[0]) == "" {
			continue
		}
		p := Person{
			Name:   field(row, 0),
			Email:  field(row, 1),
			Team:   field(row, 2),
			Title:  field(row, 3),
			Status: field(row, 4),
		}
		w.People[strings.ToLower(p.Email)] = p
	}
	return nil
}

func loadDeploys(path string, w *World) error {
	rows, err := readCSV(path)
	if err != nil {
		return fmt.Errorf("read deploys: %w", err)
	}
	for i, row := range rows {
		if i == 0 || len(row) == 0 || strings.TrimSpace(row[0]) == "" {
			continue
		}
		at, err := time.Parse(time.RFC3339, field(row, 0))
		if err != nil {
			return fmt.Errorf("parse deploy at %q: %w", field(row, 0), err)
		}
		w.Deploys = append(w.Deploys, Deploy{
			At:      at,
			Service: field(row, 1),
			Image:   field(row, 2),
			Digest:  field(row, 3),
			Host:    field(row, 4),
		})
	}
	return nil
}

func loadTickets(path string, w *World) error {
	rows, err := readCSV(path)
	if err != nil {
		return fmt.Errorf("read tickets: %w", err)
	}
	for i, row := range rows {
		if i == 0 || len(row) == 0 || strings.TrimSpace(row[0]) == "" {
			continue
		}
		w.Tickets = append(w.Tickets, Ticket{
			ID:       field(row, 0),
			OpenedAt: field(row, 1),
			Team:     field(row, 2),
			Target:   field(row, 3),
			Summary:  field(row, 4),
			Status:   field(row, 5),
		})
	}
	return nil
}

func loadImages(path string, w *World) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read image labels: %w", err)
	}
	var list []ImageLabels
	if err := json.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("parse image labels: %w", err)
	}
	for _, img := range list {
		w.Images[img.Ref] = img
	}
	return nil
}

// SetHost updates a host record in memory (used after editing a resource).
func (w *World) SetHost(h Host) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.Hosts == nil {
		w.Hosts = make(map[string]Host)
	}
	w.Hosts[h.Hostname] = h
}

// SetImageService updates an image's service label in memory.
func (w *World) SetImageService(ref, service string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if img, ok := w.Images[ref]; ok {
		img.Service = service
		w.Images[ref] = img
	}
}
