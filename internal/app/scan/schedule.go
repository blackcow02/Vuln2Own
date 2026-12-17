package scan

import (
	"fmt"
	"time"
)

const maxScheduleSearchDays = 366 * 8

// NextRun returns the next occurrence strictly after `after` (UTC) for a
// structured schedule.
//
//	cadence "daily": days ignored; timeOfDay HH:MM UTC.
//	cadence "weekly": days is a non-empty list of weekdays, 0=Sunday .. 6=Saturday.
//	cadence "monthly": days is a non-empty list of days of month 1..31, plus -1 meaning the last day of the month; months without the day are skipped.
//
// timeOfDay must be "HH:MM" 00:00-23:59.
// Invalid cadence, empty/invalid days, or bad time return an error.
func NextRun(after time.Time, cadence string, days []int, timeOfDay string) (time.Time, error) {
	hour, minute, err := parseTimeOfDay(timeOfDay)
	if err != nil {
		return time.Time{}, err
	}

	switch cadence {
	case "daily":
		// days ignored
	case "weekly":
		if len(days) == 0 {
			return time.Time{}, fmt.Errorf("weekly schedule requires at least one day")
		}
		for _, d := range days {
			if d < 0 || d > 6 {
				return time.Time{}, fmt.Errorf("invalid weekday %d (want 0-6)", d)
			}
		}
	case "monthly":
		if len(days) == 0 {
			return time.Time{}, fmt.Errorf("monthly schedule requires at least one day")
		}
		for _, d := range days {
			if d != -1 && (d < 1 || d > 31) {
				return time.Time{}, fmt.Errorf("invalid day of month %d (want 1-31 or -1)", d)
			}
		}
	default:
		return time.Time{}, fmt.Errorf("invalid cadence %q (want daily, weekly, or monthly)", cadence)
	}

	a := after.UTC()
	start := time.Date(a.Year(), a.Month(), a.Day(), 0, 0, 0, 0, time.UTC)
	offset := time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute

	for i := 0; i < maxScheduleSearchDays; i++ {
		day := start.AddDate(0, 0, i)
		if !scheduleDayMatches(day, cadence, days) {
			continue
		}
		candidate := day.Add(offset)
		if candidate.After(a) {
			return candidate, nil
		}
	}
	return time.Time{}, fmt.Errorf("no %s schedule occurrence found within search window", cadence)
}

func scheduleDayMatches(day time.Time, cadence string, days []int) bool {
	switch cadence {
	case "daily":
		return true
	case "weekly":
		wd := int(day.Weekday())
		for _, d := range days {
			if d == wd {
				return true
			}
		}
		return false
	case "monthly":
		dom := day.Day()
		last := daysInMonth(day.Year(), day.Month())
		for _, d := range days {
			if d == -1 && dom == last {
				return true
			}
			if d > 0 && d == dom {
				return true
			}
		}
		return false
	}
	return false
}

func parseTimeOfDay(s string) (hour, minute int, err error) {
	if len(s) != 5 || s[2] != ':' {
		return 0, 0, fmt.Errorf("invalid time of day %q (want HH:MM)", s)
	}
	for i := 0; i < 5; i++ {
		if i == 2 {
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return 0, 0, fmt.Errorf("invalid time of day %q (want HH:MM)", s)
		}
	}
	hour = int(s[0]-'0')*10 + int(s[1]-'0')
	minute = int(s[3]-'0')*10 + int(s[4]-'0')
	if hour > 23 || minute > 59 {
		return 0, 0, fmt.Errorf("invalid time of day %q (want 00:00-23:59)", s)
	}
	return hour, minute, nil
}

func daysInMonth(year int, month time.Month) int {
	// Day 0 of the following month is the last day of this month.
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}
