/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import "github.com/daeuniverse/dae/component/outbound/dialer"

// checkCounterPairing lives for one reload, across all groups, because one
// dialer object can be in several groups.
type checkCounterPairing struct {
	paired map[*dialer.Dialer]bool // new objects that have a pair
	given  map[*dialer.Dialer]bool // old objects that are in use
}

func newCheckCounterPairing() *checkCounterPairing {
	return &checkCounterPairing{paired: map[*dialer.Dialer]bool{}, given: map[*dialer.Dialer]bool{}}
}

// share pairs the Nth dialer of a name with the Nth old dialer of that name, so
// that nodes with the same name keep their own health check counters.
func (p *checkCounterPairing) share(current, previous []*dialer.Dialer) {
	old := make(map[string][]*dialer.Dialer, len(previous))
	for _, d := range previous {
		if d == nil || d.Property() == nil {
			continue
		}
		old[d.Property().Name] = append(old[d.Property().Name], d)
	}
	seen := make(map[string]int, len(current))
	for _, d := range current {
		if d == nil || d.Property() == nil {
			continue
		}
		name := d.Property().Name
		n := seen[name]
		seen[name]++
		if p.paired[d] || n >= len(old[name]) || p.given[old[name][n]] {
			continue
		}
		d.ShareCheckCounters(old[name][n])
		p.paired[d], p.given[old[name][n]] = true, true
	}
}
