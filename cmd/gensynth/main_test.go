package main

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateFromMaster(t *testing.T) {
	out := t.TempDir()
	master := filepath.Join("..", "..", "data", "synthetic", "master.yaml")
	if err := run(master, out); err != nil {
		t.Fatalf("run: %v", err)
	}

	for _, name := range []string{"cmdb.csv", "directory.csv", "deploys.csv", "tickets.csv", "image-labels.json"} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Errorf("missing output %s: %v", name, err)
		}
	}

	f, err := os.Open(filepath.Join(out, "cmdb.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 2 || rows[0][0] != "hostname" {
		t.Fatalf("unexpected cmdb rows: %v", rows)
	}
	// Traps: hr-app-02 owned by a departed person, db-stg-01 has no owner.
	foundStale, foundNoOwner := false, false
	for _, r := range rows[1:] {
		if r[0] == "hr-app-02" && r[5] == "D. Novak" {
			foundStale = true
		}
		if r[0] == "db-stg-01" && r[5] == "" && r[6] == "" {
			foundNoOwner = true
		}
	}
	if !foundStale {
		t.Error("hr-app-02 stale owner trap missing")
	}
	if !foundNoOwner {
		t.Error("db-stg-01 no-owner trap missing")
	}
}

func TestValidateRejectsUnknownTeam(t *testing.T) {
	w := World{
		Teams:  []Team{{Name: "Data"}},
		People: []Person{{Name: "A", Email: "a@demo.com", Team: "Nope"}},
	}
	if err := Validate(w); err == nil {
		t.Fatal("expected validation error for unknown team")
	}
}
