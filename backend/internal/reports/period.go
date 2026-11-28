// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package reports

import (
	"errors"
	"time"
)

// MaxPeriod limits custom periods.
const MaxPeriod = 366 * 24 * time.Hour

// Period presets.
const (
	PeriodLastMonth = "last-month"
	PeriodThisMonth = "this-month"
	PeriodCustom    = "custom"
)

// Month returns [first day of the month of t, first day of the next month) in loc.
func Month(t time.Time, loc *time.Location) (time.Time, time.Time) {
	t = t.In(loc)
	from := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, loc)
	return from, from.AddDate(0, 1, 0)
}

// PreviousMonth returns the month before the one containing t.
func PreviousMonth(t time.Time, loc *time.Location) (time.Time, time.Time) {
	from, _ := Month(t, loc)
	return Month(from.AddDate(0, 0, -1), loc)
}

// ErrPeriod describes an invalid period; Field names the parameter.
type ErrPeriod struct{ Field, Message string }

func (e *ErrPeriod) Error() string { return e.Field + ": " + e.Message }

// ParsePeriod resolves a preset or a custom range of dates (YYYY-MM-DD, "to" inclusive) in loc.
func ParsePeriod(preset, fromDate, toDate string, now time.Time, loc *time.Location) (time.Time, time.Time, error) {
	switch preset {
	case "", PeriodLastMonth:
		from, to := PreviousMonth(now, loc)
		return from, to, nil
	case PeriodThisMonth:
		from, to := Month(now, loc)
		return from, to, nil
	case PeriodCustom:
	default:
		return time.Time{}, time.Time{}, &ErrPeriod{"period", "last-month, this-month or custom"}
	}
	from, err := time.ParseInLocation("2006-01-02", fromDate, loc)
	if err != nil {
		return time.Time{}, time.Time{}, &ErrPeriod{"from", "date YYYY-MM-DD required"}
	}
	last, err := time.ParseInLocation("2006-01-02", toDate, loc)
	if err != nil {
		return time.Time{}, time.Time{}, &ErrPeriod{"to", "date YYYY-MM-DD required"}
	}
	to := time.Date(last.Year(), last.Month(), last.Day()+1, 0, 0, 0, 0, loc)
	switch {
	case !to.After(from):
		return time.Time{}, time.Time{}, &ErrPeriod{"to", "must not be before from"}
	case to.Sub(from) > MaxPeriod:
		return time.Time{}, time.Time{}, &ErrPeriod{"to", "at most 366 days"}
	case from.After(now):
		return time.Time{}, time.Time{}, &ErrPeriod{"from", "must not be in the future"}
	}
	return from, to, nil
}

// IsPeriodError reports whether err is an *ErrPeriod.
func IsPeriodError(err error) (*ErrPeriod, bool) {
	var p *ErrPeriod
	ok := errors.As(err, &p)
	return p, ok
}
