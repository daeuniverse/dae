/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"fmt"
	"math"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/component/dns"
	dnsmessage "github.com/miekg/dns"
)

var dnsLatencyHistogramBounds = []float64{
	0.001, 0.0025, 0.005, 0.01, 0.025, 0.05,
	0.1, 0.25, 0.5, 1, 2, 5,
}

// DnsHistogramSnapshot has cumulative bucket counts.
type DnsHistogramSnapshot struct {
	Count   uint64
	Sum     float64
	Buckets map[float64]uint64
}

// DnsCountersSnapshot has the DNS counters that have no label.
type DnsCountersSnapshot struct {
	QueryTotal        uint64
	CacheHitTotal     uint64
	CacheLazyHitTotal uint64
	RejectedTotal     uint64
	RefusedTotal      uint64
}

// DnsUpstreamMetricsSnapshot has the metrics of one upstream.
type DnsUpstreamMetricsSnapshot struct {
	QueryTotal uint64
	ErrTotal   uint64
	InFlight   int32
	Latency    DnsHistogramSnapshot
}

type dnsLatencyHistogram struct {
	count   atomic.Uint64
	sumBits atomic.Uint64
	buckets []atomic.Uint64
}

type dnsUpstreamMetric struct {
	queryTotal atomic.Uint64
	errTotal   atomic.Uint64
	inFlight   atomic.Int32
	latency    *dnsLatencyHistogram
}

func newDnsLatencyHistogram() *dnsLatencyHistogram {
	return &dnsLatencyHistogram{
		buckets: make([]atomic.Uint64, len(dnsLatencyHistogramBounds)+1),
	}
}

func addAtomicFloat64(bits *atomic.Uint64, delta float64) {
	for {
		oldBits := bits.Load()
		newBits := math.Float64bits(math.Float64frombits(oldBits) + delta)
		if bits.CompareAndSwap(oldBits, newBits) {
			return
		}
	}
}

func (h *dnsLatencyHistogram) Observe(seconds float64) {
	if h == nil {
		return
	}
	if seconds < 0 {
		seconds = 0
	}
	idx := len(dnsLatencyHistogramBounds)
	for i, bound := range dnsLatencyHistogramBounds {
		if seconds <= bound {
			idx = i
			break
		}
	}
	h.buckets[idx].Add(1)
	h.count.Add(1)
	addAtomicFloat64(&h.sumBits, seconds)
}

func (h *dnsLatencyHistogram) Snapshot() DnsHistogramSnapshot {
	if h == nil {
		return DnsHistogramSnapshot{}
	}
	buckets := make(map[float64]uint64, len(dnsLatencyHistogramBounds))
	var cumulative uint64
	for i, bound := range dnsLatencyHistogramBounds {
		cumulative += h.buckets[i].Load()
		buckets[bound] = cumulative
	}
	return DnsHistogramSnapshot{
		// An Observe that runs now can add to a bucket before it adds to count.
		Count:   max(h.count.Load(), cumulative),
		Sum:     math.Float64frombits(h.sumBits.Load()),
		Buckets: buckets,
	}
}

func (c *DnsController) initDnsMetricsState() {
	c.dnsMetricsInit.Do(func() {
		if c.dnsResponseLatency == nil {
			c.dnsResponseLatency = newDnsLatencyHistogram()
		}
	})
}

// dnsUpstreamMetricLabel omits the path, because a DoH path often has a
// personal token.
func dnsUpstreamMetricLabel(upstream *dns.Upstream, isAsIs bool) string {
	if isAsIs {
		return "asis"
	}
	return string(upstream.Scheme) + "://" + net.JoinHostPort(upstream.Hostname, strconv.Itoa(int(upstream.Port)))
}

func (c *DnsController) getOrCreateDnsUpstreamMetric(upstream string) *dnsUpstreamMetric {
	if val, ok := c.dnsUpstreamMetrics.Load(upstream); ok {
		return val.(*dnsUpstreamMetric)
	}
	actual, _ := c.dnsUpstreamMetrics.LoadOrStore(upstream, &dnsUpstreamMetric{latency: newDnsLatencyHistogram()})
	return actual.(*dnsUpstreamMetric)
}

func (c *DnsController) observeDnsResponseLatency(latency time.Duration) {
	c.initDnsMetricsState()
	c.dnsResponseLatency.Observe(latency.Seconds())
}

// DnsCountersSnapshot returns the current DNS counters.
func (c *DnsController) DnsCountersSnapshot() DnsCountersSnapshot {
	if c == nil || c.dnsControllerStore == nil {
		return DnsCountersSnapshot{}
	}
	return DnsCountersSnapshot{
		QueryTotal:        c.dnsQueryTotal.Load(),
		CacheHitTotal:     c.dnsCacheHitTotal.Load(),
		CacheLazyHitTotal: c.dnsCacheLazyHitTotal.Load(),
		RejectedTotal:     c.dnsRejectedTotal.Load(),
		RefusedTotal:      c.dnsRefusedTotal.Load(),
	}
}

// DnsResponseLatencySnapshot returns the end-to-end latency histogram.
func (c *DnsController) DnsResponseLatencySnapshot() DnsHistogramSnapshot {
	if c == nil || c.dnsControllerStore == nil {
		return DnsHistogramSnapshot{}
	}
	c.initDnsMetricsState()
	return c.dnsResponseLatency.Snapshot()
}

// DnsUpstreamSnapshot returns the metrics of each upstream that had an exchange.
func (c *DnsController) DnsUpstreamSnapshot() map[string]DnsUpstreamMetricsSnapshot {
	if c == nil || c.dnsControllerStore == nil {
		return nil
	}
	snapshot := make(map[string]DnsUpstreamMetricsSnapshot)
	c.dnsUpstreamMetrics.Range(func(key, value any) bool {
		metric := value.(*dnsUpstreamMetric)
		snapshot[key.(string)] = DnsUpstreamMetricsSnapshot{
			QueryTotal: metric.queryTotal.Load(),
			ErrTotal:   metric.errTotal.Load(),
			InFlight:   metric.inFlight.Load(),
			Latency:    metric.latency.Snapshot(),
		}
		return true
	})
	return snapshot
}

// ConcurrencyInUse returns the number of client queries in progress.
func (c *DnsController) ConcurrencyInUse() int {
	if c == nil || c.dnsControllerStore == nil {
		return 0
	}
	return int(c.dnsConcurrencyInFlight.Load())
}

// ForwarderCacheInfo returns the number of cached forwarders.
func (c *DnsController) ForwarderCacheInfo() (count int) {
	if c == nil || c.dnsControllerStore == nil {
		return 0
	}
	c.dnsForwarderCache.Range(func(_, _ any) bool {
		count++
		return true
	})
	return count
}

func (c *DnsController) noteDNSCacheServed(lazy bool) {
	c.dnsCacheHitTotal.Add(1)
	if lazy {
		c.dnsCacheLazyHitTotal.Add(1)
	}
}

type dnsSingleflightResult struct {
	msg       *dnsmessage.Msg
	fromCache bool
	lazy      bool
}

// deliverSingleflightPackedCache writes a pre-packed cache entry when one
// exists. It counts a hit only when the singleflight leader read the cache.
func (c *DnsController) deliverSingleflightPackedCache(
	dnsMessage *dnsmessage.Msg,
	req *udpRequest,
	responseWriter dnsmessage.ResponseWriter,
	responseCacheKey string,
	result dnsSingleflightResult,
) (handled bool, err error) {
	if responseCacheKey == "" {
		return false, nil
	}
	resp, _ := c.LookupDnsRespCache_(dnsMessage, responseCacheKey, false)
	if resp == nil {
		return false, nil
	}
	if err = c.writeCachedResponse(resp, dnsMessage.Id, req, responseWriter, dnsMessage); err != nil {
		return true, err
	}
	if result.fromCache {
		c.noteDNSCacheServed(result.lazy)
	}
	return true, nil
}

// dnsCacheEntryStale reports that the deadline of the entry has passed. The
// lookup reports a refresh only to the one query that must start it, but the
// other queries also get the stale reply. Call it before the refresh starts.
// Known limit: it reads the entry a second time, so a refresh that finishes
// between the two reads can classify one hit wrongly.
func (c *DnsController) dnsCacheEntryStale(cacheKey string) bool {
	value, ok := c.dnsCache.Load(cacheKey)
	if !ok {
		return false
	}
	cache, ok := value.(*DnsCache)
	return ok && !cache.Deadline.After(time.Now())
}

// finishDNSUpstreamExchange records latency for one upstream exchange and
// counts forward failures and question-echo mismatches as errors.
func (c *DnsController) finishDNSUpstreamExchange(metric *dnsUpstreamMetric, upstreamName string, started time.Time, reqQuestion dnsmessage.Question, resp *dnsmessage.Msg, forwardErr error) error {
	metric.latency.Observe(time.Since(started).Seconds())
	exchangeErr := forwardErr
	if exchangeErr == nil && reqQuestion.Name != "" && !questionEchoMatches(reqQuestion, resp) {
		exchangeErr = fmt.Errorf("upstream %v reply does not echo the request question (possible spoofing or upstream cross-talk); dropped", upstreamName)
	}
	if exchangeErr != nil {
		metric.errTotal.Add(1)
	}
	return exchangeErr
}
