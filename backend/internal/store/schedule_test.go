// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store

import (
	"testing"
	"time"
)

func TestScheduleActive(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	at := func(day, hh, mm int) time.Time { return time.Date(2026, 11, 23+day, hh, mm, 0, 0, berlin) } // 23 = Monday
	weekdays := []int{1, 2, 3, 4, 5}
	cases := []struct {
		name string
		s    *Schedule
		t    time.Time
		want bool
	}{
		{"nil = always", nil, at(0, 3, 0), true},
		{"office hours inside", &Schedule{Days: weekdays, From: "08:00", To: "17:00"}, at(0, 8, 0), true},
		{"office hours end exclusive", &Schedule{Days: weekdays, From: "08:00", To: "17:00"}, at(0, 17, 0), false},
		{"office hours weekend", &Schedule{Days: weekdays, From: "08:00", To: "17:00"}, at(5, 10, 0), false},
		{"night evening", &Schedule{From: "18:00", To: "08:00"}, at(0, 23, 0), true},
		{"night morning", &Schedule{From: "18:00", To: "08:00"}, at(1, 7, 59), true},
		{"night daytime", &Schedule{From: "18:00", To: "08:00"}, at(1, 12, 0), false},
		// weekday nights: Friday night runs into Saturday morning, Sunday night does not start
		{"weekday night sat morning", &Schedule{Days: weekdays, From: "18:00", To: "08:00"}, at(5, 6, 0), true},
		{"weekday night mon early", &Schedule{Days: weekdays, From: "18:00", To: "08:00"}, at(0, 6, 0), false},
		{"weekend whole day", &Schedule{Days: []int{6, 7}, From: "00:00", To: "00:00"}, at(6, 15, 0), true},
		{"weekend whole day monday", &Schedule{Days: []int{6, 7}, From: "00:00", To: "00:00"}, at(0, 15, 0), false},
	}
	for _, c := range cases {
		if got := c.s.Active(c.t.UTC(), berlin); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
	for _, bad := range []Schedule{{From: "8:00", To: "17:00"}, {From: "08:00", To: "24:00"}, {Days: []int{0}, From: "08:00", To: "17:00"}} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
