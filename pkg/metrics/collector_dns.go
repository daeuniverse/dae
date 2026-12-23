/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import (
	"github.com/daeuniverse/dae/control"
	"github.com/prometheus/client_golang/prometheus"
)

type DnsCollector struct {
	state *State

	cacheEntries      *prometheus.Desc
	concurrencyInUse  *prometheus.Desc
	forwarderCache    *prometheus.Desc
	forwarderInFlight *prometheus.Desc
	queryTotal        *prometheus.Desc
	cacheHitTotal     *prometheus.Desc
	cacheLazyHitTotal *prometheus.Desc
	upstreamQuery     *prometheus.Desc
	upstreamErr       *prometheus.Desc
	rejectedTotal     *prometheus.Desc
	refusedTotal      *prometheus.Desc
	responseLatency   *prometheus.Desc
	upstreamLatency   *prometheus.Desc
}

// dnsScrape is what one scrape reads from the DNS controller.
type dnsScrape struct {
	cacheEntries     int
	concurrencyInUse int
	forwarderCache   int
	counters         control.DnsCountersSnapshot
	latency          control.DnsHistogramSnapshot
	upstreams        map[string]control.DnsUpstreamMetricsSnapshot
}

func NewDnsCollector(state *State) *DnsCollector {
	desc := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc("dae_dns_"+name, help, labels, nil)
	}
	return &DnsCollector{
		state:             state,
		cacheEntries:      desc("cache_entries", "Current number of entries in the DNS response cache"),
		concurrencyInUse:  desc("concurrency_in_use", "The number of client DNS queries currently being handled by dae"),
		forwarderCache:    desc("forwarder_cache_entries", "Current number of cached DNS forwarder connections"),
		forwarderInFlight: desc("forwarder_in_flight", "The number of DNS queries currently being forwarded to the upstream", "upstream"),
		queryTotal:        desc("query_total", "Total number of DNS queries handled by dae"),
		cacheHitTotal:     desc("cache_hit_total", "Total number of DNS queries answered from the response cache, including stale (lazy) hits also counted in dae_dns_cache_lazy_hit_total"),
		cacheLazyHitTotal: desc("cache_lazy_hit_total", "Total number of stale DNS cache responses served"),
		upstreamQuery:     desc("upstream_query_total", "Total number of DNS upstream forwarding attempts", "upstream"),
		upstreamErr:       desc("upstream_err_total", "Total number of failed DNS upstream forwarding attempts", "upstream"),
		rejectedTotal:     desc("rejected_total", "Total number of DNS queries rejected by a DNS request rule"),
		refusedTotal:      desc("refused_total", "Total number of refused DNS responses due to overload protection"),
		responseLatency:   desc("response_latency_seconds", "End-to-end DNS handling latency in seconds"),
		upstreamLatency:   desc("upstream_latency_seconds", "DNS upstream forwarding latency in seconds", "upstream"),
	}
}

func (c *DnsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.cacheEntries
	ch <- c.concurrencyInUse
	ch <- c.forwarderCache
	ch <- c.forwarderInFlight
	ch <- c.queryTotal
	ch <- c.cacheHitTotal
	ch <- c.cacheLazyHitTotal
	ch <- c.upstreamQuery
	ch <- c.upstreamErr
	ch <- c.rejectedTotal
	ch <- c.refusedTotal
	ch <- c.responseLatency
	ch <- c.upstreamLatency
}

func (c *DnsCollector) Collect(ch chan<- prometheus.Metric) {
	cp := c.state.GetControlPlane()
	if cp == nil {
		return
	}
	dc := activeDnsController(cp.ActiveDnsController)
	if dc == nil {
		return
	}
	for _, m := range c.convert(readDnsScrape(dc)) {
		ch <- m
	}
}

// activeDnsController reads again on nil: a reload publishes the handoff
// pointer before it clears the old one.
func activeDnsController(read func() *control.DnsController) *control.DnsController {
	if dc := read(); dc != nil {
		return dc
	}
	return read()
}

func readDnsScrape(dc *control.DnsController) dnsScrape {
	return dnsScrape{
		cacheEntries:     dc.DnsCacheSize(),
		concurrencyInUse: dc.ConcurrencyInUse(),
		forwarderCache:   dc.ForwarderCacheInfo(),
		counters:         dc.DnsCountersSnapshot(),
		latency:          dc.DnsResponseLatencySnapshot(),
		upstreams:        dc.DnsUpstreamSnapshot(),
	}
}

func (c *DnsCollector) convert(s dnsScrape) []prometheus.Metric {
	gauge := func(d *prometheus.Desc, v int, labels ...string) prometheus.Metric {
		return prometheus.MustNewConstMetric(d, prometheus.GaugeValue, float64(v), labels...)
	}
	counter := func(d *prometheus.Desc, v uint64, labels ...string) prometheus.Metric {
		return prometheus.MustNewConstMetric(d, prometheus.CounterValue, float64(v), labels...)
	}
	histogram := func(d *prometheus.Desc, h control.DnsHistogramSnapshot, labels ...string) prometheus.Metric {
		return prometheus.MustNewConstHistogram(d, h.Count, h.Sum, h.Buckets, labels...)
	}
	metrics := []prometheus.Metric{
		gauge(c.cacheEntries, s.cacheEntries),
		gauge(c.concurrencyInUse, s.concurrencyInUse),
		gauge(c.forwarderCache, s.forwarderCache),
		counter(c.queryTotal, s.counters.QueryTotal),
		counter(c.cacheHitTotal, s.counters.CacheHitTotal),
		counter(c.cacheLazyHitTotal, s.counters.CacheLazyHitTotal),
		counter(c.rejectedTotal, s.counters.RejectedTotal),
		counter(c.refusedTotal, s.counters.RefusedTotal),
		histogram(c.responseLatency, s.latency),
	}
	for upstream, m := range s.upstreams {
		upstream = labelValue(upstream)
		metrics = append(metrics,
			gauge(c.forwarderInFlight, int(m.InFlight), upstream),
			counter(c.upstreamQuery, m.QueryTotal, upstream),
			counter(c.upstreamErr, m.ErrTotal, upstream),
			histogram(c.upstreamLatency, m.Latency, upstream),
		)
	}
	return metrics
}
