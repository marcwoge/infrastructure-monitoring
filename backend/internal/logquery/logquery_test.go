// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package logquery

import (
	"slices"
	"testing"
)

func TestTextFilters(t *testing.T) {
	for in, want := range map[string][]string{
		`timeout "disk full"`:                    {`i("timeout")`, `i("disk full")`},
		`unit:ssh* -cron`:                        {`unit:i("ssh"*)`, `-i("cron")`},
		`duration_ms:>500 status:>=400 x.y:<1.5`: {`duration_ms:>500`, `status:>=400`, `x.y:<1.5`},
		`-duration_ms:<=10`:                      {`-duration_ms:<=10`},
		`>500 status:>abc`:                       {`i(">500")`, `status:i(">abc")`},
	} {
		if got := TextFilters(in); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}
