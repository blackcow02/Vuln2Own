package app

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/blackcow02/vuln2own/internal/app/scan"
	"github.com/blackcow02/vuln2own/internal/core"
)

const (
	settingScoutUsername   = "scout.username"
	settingScoutPassword   = "scout.password"
	settingScheduleCadence = "schedule.default_cadence"
	settingScheduleDays    = "schedule.default_days"
	settingScheduleTime    = "schedule.default_time_of_day"
	settingSetupDismissed  = "setup.dismissed"
)

// GetSettings returns the editable settings. The Scout password is never
// returned; only whether one is stored.
func (a *App) GetSettings(ctx context.Context) (core.Settings, error) {
	var s core.Settings
	user, _, err := a.store.GetSetting(ctx, settingScoutUsername)
	if err != nil {
		return core.Settings{}, err
	}
	pass, _, err := a.store.GetSetting(ctx, settingScoutPassword)
	if err != nil {
		return core.Settings{}, err
	}
	s.ScoutUsername = user
	s.HasScoutPassword = pass != ""

	cadence, ok, err := a.store.GetSetting(ctx, settingScheduleCadence)
	if err != nil {
		return core.Settings{}, err
	}
	if ok && cadence != "" {
		s.Schedule.Cadence = cadence
	} else {
		s.Schedule.Cadence = "daily"
	}
	daysJSON, ok, err := a.store.GetSetting(ctx, settingScheduleDays)
	if err != nil {
		return core.Settings{}, err
	}
	if ok && daysJSON != "" {
		_ = json.Unmarshal([]byte(daysJSON), &s.Schedule.Days)
	}
	tod, ok, err := a.store.GetSetting(ctx, settingScheduleTime)
	if err != nil {
		return core.Settings{}, err
	}
	if ok && tod != "" {
		s.Schedule.TimeOfDay = tod
	} else {
		s.Schedule.TimeOfDay = "02:00"
	}
	return s, nil
}

// SaveSettings stores editable settings. An empty ScoutPassword keeps the
// stored password; a non-empty one replaces it.
func (a *App) SaveSettings(ctx context.Context, s core.Settings) error {
	if s.ScoutUsername != "" {
		if err := a.store.SetSetting(ctx, settingScoutUsername, s.ScoutUsername); err != nil {
			return err
		}
	}
	if s.ScoutPassword != "" {
		if err := a.store.SetSetting(ctx, settingScoutPassword, s.ScoutPassword); err != nil {
			return err
		}
	}
	if s.Schedule.Cadence != "" {
		tod := s.Schedule.TimeOfDay
		if tod == "" {
			tod = "02:00"
		}
		if _, err := scan.NextRun(time.Now().UTC(), s.Schedule.Cadence, s.Schedule.Days, tod); err != nil {
			return fmt.Errorf("%w: %v", core.ErrInvalid, err)
		}
		daysJSON, err := json.Marshal(s.Schedule.Days)
		if err != nil {
			return err
		}
		if err := a.store.SetSetting(ctx, settingScheduleCadence, s.Schedule.Cadence); err != nil {
			return err
		}
		if err := a.store.SetSetting(ctx, settingScheduleDays, string(daysJSON)); err != nil {
			return err
		}
		if err := a.store.SetSetting(ctx, settingScheduleTime, tod); err != nil {
			return err
		}
	}
	return nil
}
