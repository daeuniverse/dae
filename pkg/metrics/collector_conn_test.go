/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import (
	"testing"

	"github.com/daeuniverse/dae/control"
)

func TestCollectOutboundsSkipsBlock(t *testing.T) {
	got := gatherValues(t, metricSlice(NewConnCollector(nil).convert(connScrape{
		tcpActive:     1,
		udpEndpoints:  2,
		udpTaskQueues: 3,
		outbounds: []control.OutboundCounterSnapshot{
			{Name: "direct", Kind: "builtin", TotalConnections: 4, Errors: 5},
			{Name: "block", Kind: "builtin", TotalConnections: 6, Errors: 7},
			{Name: "proxy", Kind: "group", TotalConnections: 8, Errors: 9},
		},
	})))

	requireValues(t, got, map[string]float64{
		"dae_tcp_connections_active{}":            1,
		"dae_udp_endpoints_active{}":              2,
		"dae_udp_task_queues_active{}":            3,
		"dae_connections_total{group=direct}":     4,
		"dae_outbound_errors_total{group=direct}": 5,
		"dae_connections_total{group=proxy}":      8,
		"dae_outbound_errors_total{group=proxy}":  9,
	})
}

func TestConnCollectorWithZeroControlPlaneHasNoOutboundSeries(t *testing.T) {
	plane := &control.ControlPlane{}
	got := gatherValues(t, NewConnCollector(NewState(func() *control.ControlPlane { return plane })))

	if len(got) != 3 {
		t.Fatalf("series = %v, want only the three gauges", got)
	}
	// A closed control plane must not panic either.
	_ = plane.Close()
	gatherValues(t, NewConnCollector(NewState(func() *control.ControlPlane { return plane })))
}
