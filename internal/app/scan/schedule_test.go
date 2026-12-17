package scan

import (
	"testing"
	"time"
)

func mustUTC(t *testing.T, s string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("parse time %q: %v", s, err)
	}
	return parsed
}

func TestNextRun(t *testing.T) {
	tests := []struct {
		name      string
		after     string
		cadence   string
		days      []int
		timeOfDay string
		want      string
	}{
		// daily
		{
			name: "daily before time", after: "2026-01-01T00:00:00Z",
			cadence: "daily", timeOfDay: "09:00", want: "2026-01-01T09:00:00Z",
		},
		{
			name: "daily at time returns next day", after: "2026-01-01T09:00:00Z",
			cadence: "daily", timeOfDay: "09:00", want: "2026-01-02T09:00:00Z",
		},
		{
			name: "daily after time", after: "2026-01-01T09:01:00Z",
			cadence: "daily", timeOfDay: "09:00", want: "2026-01-02T09:00:00Z",
		},
		{
			name: "daily year rollover", after: "2026-12-31T10:00:00Z",
			cadence: "daily", timeOfDay: "09:00", want: "2027-01-01T09:00:00Z",
		},
		{
			name: "daily ignores days", after: "2026-01-01T10:00:00Z",
			cadence: "daily", days: []int{99}, timeOfDay: "09:30", want: "2026-01-02T09:30:00Z",
		},
		{
			name: "daily converts non-UTC input", after: "2026-01-01T10:00:00+02:00",
			cadence: "daily", timeOfDay: "09:00", want: "2026-01-01T09:00:00Z",
		},
		{
			name: "daily midnight boundary", after: "2026-01-01T23:59:00Z",
			cadence: "daily", timeOfDay: "00:00", want: "2026-01-02T00:00:00Z",
		},
		// weekly
		{
			name: "weekly next selected day", after: "2026-01-06T10:00:00Z", // Tuesday
			cadence: "weekly", days: []int{1, 3}, timeOfDay: "09:00", want: "2026-01-07T09:00:00Z", // Wednesday
		},
		{
			name: "weekly same day before time", after: "2026-01-05T08:59:00Z", // Monday
			cadence: "weekly", days: []int{1}, timeOfDay: "09:00", want: "2026-01-05T09:00:00Z",
		},
		{
			name: "weekly same day at time rolls to next week", after: "2026-01-05T09:00:00Z", // Monday
			cadence: "weekly", days: []int{1}, timeOfDay: "09:00", want: "2026-01-12T09:00:00Z",
		},
		{
			name: "weekly across week boundary", after: "2026-01-07T10:00:00Z", // Wednesday
			cadence: "weekly", days: []int{1, 3}, timeOfDay: "09:00", want: "2026-01-12T09:00:00Z", // Monday
		},
		{
			name: "weekly sunday across boundary", after: "2026-01-10T12:00:00Z", // Saturday
			cadence: "weekly", days: []int{0}, timeOfDay: "09:00", want: "2026-01-11T09:00:00Z", // Sunday
		},
		{
			name: "weekly saturday from sunday", after: "2026-01-11T09:00:00Z", // Sunday
			cadence: "weekly", days: []int{6}, timeOfDay: "09:00", want: "2026-01-17T09:00:00Z", // Saturday
		},
		{
			name: "weekly year rollover", after: "2026-12-31T10:00:00Z", // Thursday
			cadence: "weekly", days: []int{5}, timeOfDay: "08:00", want: "2027-01-01T08:00:00Z", // Friday
		},
		// monthly
		{
			name: "monthly first", after: "2026-01-10T00:00:00Z",
			cadence: "monthly", days: []int{1}, timeOfDay: "09:00", want: "2026-02-01T09:00:00Z",
		},
		{
			name: "monthly fifteenth before", after: "2026-01-10T00:00:00Z",
			cadence: "monthly", days: []int{15}, timeOfDay: "09:00", want: "2026-01-15T09:00:00Z",
		},
		{
			name: "monthly fifteenth at time", after: "2026-01-15T09:00:00Z",
			cadence: "monthly", days: []int{15}, timeOfDay: "09:00", want: "2026-02-15T09:00:00Z",
		},
		{
			name: "monthly 31st skips february non-leap", after: "2026-01-31T10:00:00Z",
			cadence: "monthly", days: []int{31}, timeOfDay: "09:00", want: "2026-03-31T09:00:00Z",
		},
		{
			name: "monthly 31st skips 30-day month", after: "2026-04-01T00:00:00Z",
			cadence: "monthly", days: []int{31}, timeOfDay: "09:00", want: "2026-05-31T09:00:00Z",
		},
		{
			name: "monthly 31st skips february leap year", after: "2028-01-31T10:00:00Z",
			cadence: "monthly", days: []int{31}, timeOfDay: "09:00", want: "2028-03-31T09:00:00Z",
		},
		{
			name: "monthly last day february leap year", after: "2028-02-01T00:00:00Z",
			cadence: "monthly", days: []int{-1}, timeOfDay: "09:00", want: "2028-02-29T09:00:00Z",
		},
		{
			name: "monthly last day february non-leap", after: "2027-02-01T00:00:00Z",
			cadence: "monthly", days: []int{-1}, timeOfDay: "09:00", want: "2027-02-28T09:00:00Z",
		},
		{
			name: "monthly last day after occurrence", after: "2026-04-30T10:00:00Z",
			cadence: "monthly", days: []int{-1}, timeOfDay: "09:00", want: "2026-05-31T09:00:00Z",
		},
		{
			name: "monthly last day december to january", after: "2026-12-31T10:00:00Z",
			cadence: "monthly", days: []int{-1}, timeOfDay: "09:00", want: "2027-01-31T09:00:00Z",
		},
		{
			name: "monthly 29th skips non-leap february", after: "2027-02-01T00:00:00Z",
			cadence: "monthly", days: []int{29}, timeOfDay: "09:00", want: "2027-03-29T09:00:00Z",
		},
		{
			name: "monthly 29th occurs in leap february", after: "2028-02-01T00:00:00Z",
			cadence: "monthly", days: []int{29}, timeOfDay: "09:00", want: "2028-02-29T09:00:00Z",
		},
		{
			name: "monthly multiple days picks earliest", after: "2026-02-20T00:00:00Z",
			cadence: "monthly", days: []int{15, -1}, timeOfDay: "09:00", want: "2026-02-28T09:00:00Z",
		},
		{
			name: "monthly year rollover", after: "2026-12-31T10:00:00Z",
			cadence: "monthly", days: []int{15}, timeOfDay: "09:00", want: "2027-01-15T09:00:00Z",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			after := mustUTC(t, tt.after)
			want := mustUTC(t, tt.want)
			got, err := NextRun(after, tt.cadence, tt.days, tt.timeOfDay)
			if err != nil {
				t.Fatalf("NextRun: %v", err)
			}
			if !got.Equal(want) {
				t.Errorf("NextRun = %s, want %s", got.Format(time.RFC3339), want.Format(time.RFC3339))
			}
			if got.Location() != time.UTC {
				t.Errorf("NextRun location = %v, want UTC", got.Location())
			}
		})
	}
}

func TestNextRunInvalid(t *testing.T) {
	after := mustUTC(t, "2026-01-01T00:00:00Z")
	tests := []struct {
		name      string
		cadence   string
		days      []int
		timeOfDay string
	}{
		{name: "bad cadence", cadence: "hourly", timeOfDay: "09:00"},
		{name: "empty cadence", cadence: "", timeOfDay: "09:00"},
		{name: "weekly empty days", cadence: "weekly", days: nil, timeOfDay: "09:00"},
		{name: "weekly day 7", cadence: "weekly", days: []int{7}, timeOfDay: "09:00"},
		{name: "weekly negative day", cadence: "weekly", days: []int{-1}, timeOfDay: "09:00"},
		{name: "monthly empty days", cadence: "monthly", days: []int{}, timeOfDay: "09:00"},
		{name: "monthly day 0", cadence: "monthly", days: []int{0}, timeOfDay: "09:00"},
		{name: "monthly day 32", cadence: "monthly", days: []int{32}, timeOfDay: "09:00"},
		{name: "monthly day -2", cadence: "monthly", days: []int{-2}, timeOfDay: "09:00"},
		{name: "time hour 24", cadence: "daily", timeOfDay: "24:00"},
		{name: "time minute 60", cadence: "daily", timeOfDay: "12:60"},
		{name: "time missing leading zero", cadence: "daily", timeOfDay: "9:00"},
		{name: "time seconds", cadence: "daily", timeOfDay: "12:00:00"},
		{name: "time non-digits", cadence: "daily", timeOfDay: "ab:cd"},
		{name: "time wrong separator", cadence: "daily", timeOfDay: "12-00"},
		{name: "time empty", cadence: "daily", timeOfDay: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NextRun(after, tt.cadence, tt.days, tt.timeOfDay)
			if err == nil {
				t.Errorf("NextRun = %s, want error", got.Format(time.RFC3339))
			}
		})
	}
}
