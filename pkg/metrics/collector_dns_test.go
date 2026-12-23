/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import (
	"strings"
	"testing"

	"github.com/daeuniverse/dae/control"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// scrapeCollector exports one fixed scrape through a registry.
type scrapeCollector struct {
	*DnsCollector
	scrape dnsScrape
}

func (s scrapeCollector) Collect(ch chan<- prometheus.Metric) {
	for _, m := range s.convert(s.scrape) {
		ch <- m
	}
}

func TestCollectDnsConvertsSnapshot(t *testing.T) {
	collector := scrapeCollector{NewDnsCollector(nil), dnsScrape{
		cacheEntries:     11,
		concurrencyInUse: 12,
		forwarderCache:   13,
		counters: control.DnsCountersSnapshot{
			QueryTotal:        21,
			CacheHitTotal:     22,
			CacheLazyHitTotal: 23,
			RejectedTotal:     24,
			RefusedTotal:      25,
		},
		latency: control.DnsHistogramSnapshot{Count: 3, Sum: 1.5, Buckets: map[float64]uint64{0.5: 2}},
		upstreams: map[string]control.DnsUpstreamMetricsSnapshot{
			"udp://192.0.2.53:53": {
				QueryTotal: 31,
				ErrTotal:   32,
				InFlight:   33,
				Latency:    control.DnsHistogramSnapshot{Count: 4, Sum: 2.5, Buckets: map[float64]uint64{1: 4}},
			},
		},
	}}

	const want = `
# HELP dae_dns_cache_entries Current number of entries in the DNS response cache
# TYPE dae_dns_cache_entries gauge
dae_dns_cache_entries 11
# HELP dae_dns_cache_hit_total Total number of DNS queries answered from the response cache, including stale (lazy) hits also counted in dae_dns_cache_lazy_hit_total
# TYPE dae_dns_cache_hit_total counter
dae_dns_cache_hit_total 22
# HELP dae_dns_cache_lazy_hit_total Total number of stale DNS cache responses served
# TYPE dae_dns_cache_lazy_hit_total counter
dae_dns_cache_lazy_hit_total 23
# HELP dae_dns_concurrency_in_use The number of client DNS queries currently being handled by dae
# TYPE dae_dns_concurrency_in_use gauge
dae_dns_concurrency_in_use 12
# HELP dae_dns_forwarder_cache_entries Current number of cached DNS forwarder connections
# TYPE dae_dns_forwarder_cache_entries gauge
dae_dns_forwarder_cache_entries 13
# HELP dae_dns_forwarder_in_flight The number of DNS queries currently being forwarded to the upstream
# TYPE dae_dns_forwarder_in_flight gauge
dae_dns_forwarder_in_flight{upstream="udp://192.0.2.53:53"} 33
# HELP dae_dns_query_total Total number of DNS queries handled by dae
# TYPE dae_dns_query_total counter
dae_dns_query_total 21
# HELP dae_dns_refused_total Total number of refused DNS responses due to overload protection
# TYPE dae_dns_refused_total counter
dae_dns_refused_total 25
# HELP dae_dns_rejected_total Total number of DNS queries rejected by a DNS request rule
# TYPE dae_dns_rejected_total counter
dae_dns_rejected_total 24
# HELP dae_dns_response_latency_seconds End-to-end DNS handling latency in seconds
# TYPE dae_dns_response_latency_seconds histogram
dae_dns_response_latency_seconds_bucket{le="0.5"} 2
dae_dns_response_latency_seconds_bucket{le="+Inf"} 3
dae_dns_response_latency_seconds_sum 1.5
dae_dns_response_latency_seconds_count 3
# HELP dae_dns_upstream_err_total Total number of failed DNS upstream forwarding attempts
# TYPE dae_dns_upstream_err_total counter
dae_dns_upstream_err_total{upstream="udp://192.0.2.53:53"} 32
# HELP dae_dns_upstream_latency_seconds DNS upstream forwarding latency in seconds
# TYPE dae_dns_upstream_latency_seconds histogram
dae_dns_upstream_latency_seconds_bucket{upstream="udp://192.0.2.53:53",le="1"} 4
dae_dns_upstream_latency_seconds_bucket{upstream="udp://192.0.2.53:53",le="+Inf"} 4
dae_dns_upstream_latency_seconds_sum{upstream="udp://192.0.2.53:53"} 2.5
dae_dns_upstream_latency_seconds_count{upstream="udp://192.0.2.53:53"} 4
# HELP dae_dns_upstream_query_total Total number of DNS upstream forwarding attempts
# TYPE dae_dns_upstream_query_total counter
dae_dns_upstream_query_total{upstream="udp://192.0.2.53:53"} 31
`
	if err := testutil.CollectAndCompare(collector, strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}

func TestActiveDnsControllerReadsAgainWhenNil(t *testing.T) {
	handedOff := &control.DnsController{}
	for _, tc := range []struct {
		name  string
		reads []*control.DnsController
		want  *control.DnsController
	}{
		{"the second read has the controller", []*control.DnsController{nil, handedOff}, handedOff},
		{"both reads are nil", []*control.DnsController{nil, nil}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := 0
			got := activeDnsController(func() *control.DnsController {
				dc := tc.reads[next]
				next++
				return dc
			})
			if got != tc.want {
				t.Fatalf("controller = %p, want %p", got, tc.want)
			}
		})
	}
}

func TestDnsCollectorWithoutControllerExportsNothing(t *testing.T) {
	reg := prometheus.NewRegistry()
	reg.MustRegister(NewDnsCollector(NewState(func() *control.ControlPlane { return &control.ControlPlane{} })))

	families, err := reg.Gather()

	if err != nil || len(families) != 0 {
		t.Fatalf("Gather = %v, %v; want no metric", families, err)
	}
}
