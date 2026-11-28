// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"errors"
	"slices"
	"time"
)

// Schedule is a weekly time window (on-call hours) in which a notification channel is notified.
type Schedule struct {
	// Days are ISO weekdays (1 = Monday … 7 = Sunday) on which the window starts; empty = every day.
	Days []int `json:"days"`
	// From and To are local times "HH:MM"; To before From spans midnight, From = To means the whole day.
	From string `json:"from"`
	To   string `json:"to"`
}

func parseClock(s string) (int, bool) {
	t, err := time.Parse("15:04", s)
	if err != nil || len(s) != 5 {
		return 0, false
	}
	return t.Hour()*60 + t.Minute(), true
}

// Validate checks days and times.
func (s Schedule) Validate() error {
	for _, d := range s.Days {
		if d < 1 || d > 7 {
			return errors.New("days must be 1 (Monday) to 7 (Sunday)")
		}
	}
	if _, ok := parseClock(s.From); !ok {
		return errors.New("from must be HH:MM")
	}
	if _, ok := parseClock(s.To); !ok {
		return errors.New("to must be HH:MM")
	}
	return nil
}

func isoDay(t time.Time) int {
	if d := int(t.Weekday()); d != 0 {
		return d
	}
	return 7
}

// Active reports whether t (in loc) lies in the window. A nil schedule is always active.
func (s *Schedule) Active(t time.Time, loc *time.Location) bool {
	if s == nil {
		return true
	}
	from, ok1 := parseClock(s.From)
	to, ok2 := parseClock(s.To)
	if !ok1 || !ok2 {
		return true // invalid schedules are rejected on save; never drop alerts because of one
	}
	t = t.In(loc)
	day := func(t time.Time) bool { return len(s.Days) == 0 || slices.Contains(s.Days, isoDay(t)) }
	m := t.Hour()*60 + t.Minute()
	switch {
	case from == to: // whole day
		return day(t)
	case from < to:
		return m >= from && m < to && day(t)
	default: // spans midnight: started today, or yesterday's window still runs
		return (m >= from && day(t)) || (m < to && day(t.AddDate(0, 0, -1)))
	}
}
