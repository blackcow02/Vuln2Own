package app

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/blackcow02/vuln2own/internal/app/store"
	"github.com/blackcow02/vuln2own/internal/core"
)

func newTestApp(t *testing.T) (*App, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	a, err := New(st)
	if err != nil {
		t.Fatalf("new app: %v", err)
	}
	return a, st
}

func TestSettingsRoundTripAndPasswordHidden(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestApp(t)

	got, err := a.GetSettings(ctx)
	if err != nil {
		t.Fatalf("get defaults: %v", err)
	}
	if got.Schedule.Cadence != "daily" || got.Schedule.TimeOfDay != "02:00" || got.HasScoutPassword {
		t.Fatalf("defaults = %+v", got)
	}

	in := core.Settings{
		ScoutUsername: "dockeruser",
		ScoutPassword: "secret-token",
		Schedule:      core.ScheduleDefaults{Cadence: "weekly", Days: []int{1, 4}, TimeOfDay: "03:30"},
	}
	if err := a.SaveSettings(ctx, in); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err = a.GetSettings(ctx)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.ScoutUsername != "dockeruser" || !got.HasScoutPassword {
		t.Fatalf("scout settings = %+v", got)
	}
	if got.ScoutPassword != "" {
		t.Fatalf("password must never be returned, got %q", got.ScoutPassword)
	}
	if got.Schedule.Cadence != "weekly" || !reflect.DeepEqual(got.Schedule.Days, []int{1, 4}) || got.Schedule.TimeOfDay != "03:30" {
		t.Fatalf("schedule = %+v", got.Schedule)
	}

	// Saving with an empty password keeps the stored one.
	in.ScoutPassword = ""
	in.ScoutUsername = "dockeruser2"
	if err := a.SaveSettings(ctx, in); err != nil {
		t.Fatalf("save2: %v", err)
	}
	got, _ = a.GetSettings(ctx)
	if got.ScoutUsername != "dockeruser2" || !got.HasScoutPassword {
		t.Fatalf("after empty password save: %+v", got)
	}
}

func TestSaveSettingsValidatesSchedule(t *testing.T) {
	ctx := context.Background()
	a, _ := newTestApp(t)
	err := a.SaveSettings(ctx, core.Settings{Schedule: core.ScheduleDefaults{Cadence: "hourly", TimeOfDay: "02:00"}})
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad cadence err = %v, want ErrInvalid", err)
	}
}

func TestSetupStatusAndDismiss(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	a, err := New(st, Options{ModelKeySet: false})
	if err != nil {
		t.Fatalf("new app: %v", err)
	}
	status, err := a.SetupStatus(ctx)
	if err != nil {
		t.Fatalf("setup status: %v", err)
	}
	if status.Dismissed || status.Ready || status.ModelKeySet {
		t.Fatalf("unexpected initial setup status: %+v", status)
	}
	if err := a.DismissSetup(ctx); err != nil {
		t.Fatalf("dismiss: %v", err)
	}
	status, _ = a.SetupStatus(ctx)
	if !status.Dismissed {
		t.Fatalf("expected dismissed after DismissSetup: %+v", status)
	}
}
