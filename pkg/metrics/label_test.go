/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import (
	"testing"

	"github.com/daeuniverse/dae/control"
)

func TestLabelsThatAreNotUTF8(t *testing.T) {
	network := []networkSample{{network: "tcp4"}}
	dialers := metricSlice(NewDialerCollector(nil).convert([]groupSample{{
		name:  "g\xff\xfe",
		nodes: []nodeSample{{name: "n\xff\xfe", networks: network}, {name: "n\xfe", networks: network}},
		alive: map[string]int{"tcp4": 2},
	}}))
	conns := metricSlice(NewConnCollector(nil).convert(connScrape{
		outbounds: []control.OutboundCounterSnapshot{{Name: "g\xff\xfe", Kind: "group", TotalConnections: 1}},
	}))
	dns := metricSlice(NewDnsCollector(nil).convert(dnsScrape{
		upstreams: map[string]control.DnsUpstreamMetricsSnapshot{"udp://\xff\xfe:53": {QueryTotal: 2}},
	}))

	// One registry for each, so that the collectors do not share a scrape.
	got := gatherValues(t, dialers)
	for _, series := range []string{
		"dae_dialer_alive{dialer=n\uFFFD,group=g\uFFFD,network=tcp4}",
		"dae_dialer_alive{dialer=n\uFFFD #2,group=g\uFFFD,network=tcp4}",
		"dae_group_alive_dialers_total{group=g\uFFFD,network=tcp4}",
	} {
		if _, ok := got[series]; !ok {
			t.Fatalf("missing %q in %v", series, got)
		}
	}
	if v := gatherValues(t, conns)["dae_connections_total{group=g\uFFFD}"]; v != 1 {
		t.Fatalf("connections of the group = %v, want 1", v)
	}
	if v := gatherValues(t, dns)["dae_dns_upstream_query_total{upstream=udp://\uFFFD:53}"]; v != 2 {
		t.Fatalf("queries of the upstream = %v, want 2", v)
	}
}
