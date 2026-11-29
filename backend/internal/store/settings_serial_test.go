// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package store_test

import (
	"sync"
	"testing"

	"ironwatch/internal/testdb"
)

// RaiseSettingCounter only raises and is safe for concurrent callers (several core instances).
func TestRaiseSettingCounter(t *testing.T) {
	st := testdb.New(t)
	ctx := t.Context()
	if prev, err := st.RaiseSettingCounter(ctx, "counters", "a", 5); err != nil || prev != 0 {
		t.Fatalf("%d %v", prev, err)
	}
	if prev, err := st.RaiseSettingCounter(ctx, "counters", "a", 3); err != nil || prev != 5 {
		t.Fatalf("%d %v", prev, err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := st.RaiseSettingCounter(ctx, "counters", "b", int64(i+1)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	var got map[string]int64
	if err := st.GetSetting(ctx, "counters", &got); err != nil || got["a"] != 5 || got["b"] != 20 {
		t.Fatalf("%v %v", got, err)
	}
}
