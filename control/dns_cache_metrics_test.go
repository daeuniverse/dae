/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/dns"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

func newMetricsTestController(t *testing.T) *DnsController {
	t.Helper()
	log := logrus.New()
	log.SetOutput(io.Discard)
	c := newTestDnsController()
	c.log = log
	return c
}

func storeFreshDNSCache(t *testing.T, c *DnsController, cacheKey, qname string, qtype uint16) {
	t.Helper()
	cache := &DnsCache{
		Answer: []dnsmessage.RR{&dnsmessage.A{
			Hdr: dnsmessage.RR_Header{
				Name:   qname,
				Rrtype: qtype,
				Class:  dnsmessage.ClassINET,
				Ttl:    300,
			},
			A: []byte{1, 2, 3, 4},
		}},
		Deadline:         time.Now().Add(time.Minute),
		OriginalDeadline: time.Now().Add(time.Minute),
	}
	if qtype == dnsmessage.TypeAAAA {
		cache.Answer = []dnsmessage.RR{&dnsmessage.AAAA{
			Hdr: dnsmessage.RR_Header{
				Name:   qname,
				Rrtype: dnsmessage.TypeAAAA,
				Class:  dnsmessage.ClassINET,
				Ttl:    300,
			},
			AAAA: []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		}}
	}
	if err := cache.PrepackResponse(qname, qtype); err != nil {
		t.Fatalf("PrepackResponse: %v", err)
	}
	c.storeDnsCache(cacheKey, cache)
}

func TestDNSFreshCacheReplyCountsOneHit(t *testing.T) {
	c := newMetricsTestController(t)
	const qname = "hit.example.com."
	key := c.cacheKey(qname, dnsmessage.TypeA)
	storeFreshDNSCache(t, c, key, qname, dnsmessage.TypeA)

	msg := new(dnsmessage.Msg)
	msg.SetQuestion(qname, dnsmessage.TypeA)
	handled, err := c.serveFromRespCacheWithRefresh_(msg, nil, &noopDNSResponseWriter{}, key, 0, nil)
	if err != nil || !handled {
		t.Fatalf("serve cache: handled=%v err=%v", handled, err)
	}
	counters := c.DnsCountersSnapshot()
	if counters.CacheHitTotal != 1 || counters.CacheLazyHitTotal != 0 {
		t.Fatalf("hits=%d lazy=%d, want 1 and 0", counters.CacheHitTotal, counters.CacheLazyHitTotal)
	}
}

func TestDNSSuppressedNonPreferredCacheReplyIsNotAHit(t *testing.T) {
	c := newMetricsTestController(t)
	setTestDnsControllerRuntime(c, func(rt *dnsControllerRuntimeState) {
		rt.qtypePrefer = dnsmessage.TypeAAAA
	})
	const qname = "suppress.example.com."
	storeFreshDNSCache(t, c, c.cacheKey(qname, dnsmessage.TypeAAAA), qname, dnsmessage.TypeAAAA)
	aKey := c.cacheKey(qname, dnsmessage.TypeA)
	storeFreshDNSCache(t, c, aKey, qname, dnsmessage.TypeA)

	msg := new(dnsmessage.Msg)
	msg.SetQuestion(qname, dnsmessage.TypeA)
	handled, err := c.serveFromRespCacheWithRefresh_(msg, nil, &noopDNSResponseWriter{}, aKey, 0, nil)
	if err != nil || !handled {
		t.Fatalf("suppressed cache reply: handled=%v err=%v", handled, err)
	}
	if got := c.DnsCountersSnapshot().CacheHitTotal; got != 0 {
		t.Fatalf("cache hits = %d, want 0 for a suppressed non-preferred reply", got)
	}
}

func TestDNSStaleServedRefreshCountsLazyHit(t *testing.T) {
	c := newMetricsTestController(t)
	setTestDnsControllerRuntime(c, func(rt *dnsControllerRuntimeState) {
		rt.optimisticCacheEnabled = true
		rt.optimisticCacheTtl = 120
		rt.bestDialerChooser = func(context.Context, DnsRequestSnapshot, *dns.Upstream) (*dialArgument, error) {
			return nil, errors.New("no dialer")
		}
	})
	const qname = "stale.example.com."
	key := c.cacheKey(qname, dnsmessage.TypeA)
	cache := &DnsCache{
		Answer: []dnsmessage.RR{&dnsmessage.A{
			Hdr: dnsmessage.RR_Header{
				Name:   qname,
				Rrtype: dnsmessage.TypeA,
				Class:  dnsmessage.ClassINET,
				Ttl:    30,
			},
			A: []byte{9, 9, 9, 9},
		}},
		Deadline:         time.Now().Add(-30 * time.Second),
		OriginalDeadline: time.Now().Add(-30 * time.Second),
	}
	cache.deadlineNano.Store(cache.Deadline.UnixNano())
	if err := cache.PrepackResponse(qname, dnsmessage.TypeA); err != nil {
		t.Fatalf("PrepackResponse: %v", err)
	}
	c.storeDnsCache(key, cache)

	msg := new(dnsmessage.Msg)
	msg.SetQuestion(qname, dnsmessage.TypeA)
	upstream := &dns.Upstream{Scheme: "udp", Hostname: "1.1.1.1", Port: 53}
	handled, err := c.serveFromRespCacheWithRefresh_(msg, &udpRequest{}, &noopDNSResponseWriter{}, key, 0, upstream)
	if err != nil || !handled {
		t.Fatalf("stale cache reply: handled=%v err=%v", handled, err)
	}
	counters := c.DnsCountersSnapshot()
	if counters.CacheHitTotal != 1 || counters.CacheLazyHitTotal != 1 {
		t.Fatalf("hits=%d lazy=%d, want 1 and 1", counters.CacheHitTotal, counters.CacheLazyHitTotal)
	}
}

func TestPostSingleflightPackedWriteIsNotAHitUnlessLeaderUsedCache(t *testing.T) {
	c := newMetricsTestController(t)
	const qname = "packed-after-upstream.example.com."
	key := c.cacheKey(qname, dnsmessage.TypeA)
	storeFreshDNSCache(t, c, key, qname, dnsmessage.TypeA)

	freshQuery := func() *dnsmessage.Msg {
		msg := new(dnsmessage.Msg)
		msg.SetQuestion(qname, dnsmessage.TypeA)
		return msg
	}

	handled, err := c.deliverSingleflightPackedCache(freshQuery(), nil, &noopDNSResponseWriter{}, key, dnsSingleflightResult{
		fromCache: false,
		lazy:      true,
	})
	if err != nil || !handled {
		t.Fatalf("packed write after upstream store: handled=%v err=%v", handled, err)
	}
	counters := c.DnsCountersSnapshot()
	if counters.CacheHitTotal != 0 || counters.CacheLazyHitTotal != 0 {
		t.Fatalf("upstream-resolved packed write counted as a hit: hits=%d lazy=%d", counters.CacheHitTotal, counters.CacheLazyHitTotal)
	}

	handled, err = c.deliverSingleflightPackedCache(freshQuery(), nil, &noopDNSResponseWriter{}, key, dnsSingleflightResult{
		fromCache: true,
		lazy:      true,
	})
	if err != nil || !handled {
		t.Fatalf("packed write of a leader cache short-circuit: handled=%v err=%v", handled, err)
	}
	counters = c.DnsCountersSnapshot()
	if counters.CacheHitTotal != 1 || counters.CacheLazyHitTotal != 1 {
		t.Fatalf("leader cache short-circuit hits=%d lazy=%d, want 1 and 1", counters.CacheHitTotal, counters.CacheLazyHitTotal)
	}
}

func TestDNSUpstreamQuestionMismatchCountsAsError(t *testing.T) {
	c := newMetricsTestController(t)
	metric := c.getOrCreateDnsUpstreamMetric("udp://1.1.1.1:53")
	resp := new(dnsmessage.Msg)
	resp.SetQuestion("other.example.com.", dnsmessage.TypeA)
	err := c.finishDNSUpstreamExchange(metric, "udp://1.1.1.1:53", time.Now(), dnsmessage.Question{
		Name:  "example.com.",
		Qtype: dnsmessage.TypeA,
	}, resp, nil)
	if err == nil {
		t.Fatal("expected question-echo mismatch")
	}
	snapshot := c.DnsUpstreamSnapshot()["udp://1.1.1.1:53"]
	if snapshot.ErrTotal != 1 {
		t.Fatalf("upstream err = %d, want 1", snapshot.ErrTotal)
	}
	if snapshot.Latency.Count != 1 {
		t.Fatalf("upstream latency count = %d, want 1", snapshot.Latency.Count)
	}
}

// runOnWorkContext calls run when the controller derives the work context of the
// singleflight leader: after the outer cache miss, before the leader lookup.
type runOnWorkContext struct {
	context.Context
	run func()
}

func (c runOnWorkContext) Done() <-chan struct{} {
	c.run()
	return c.Context.Done()
}

// beforeSingleflightLeader runs run once between the two cache lookups.
func beforeSingleflightLeader(c *DnsController, run func()) {
	var once sync.Once
	setTestDnsControllerRuntime(c, func(rt *dnsControllerRuntimeState) {
		rt.lifecycleCtx = runOnWorkContext{context.Background(), func() { once.Do(run) }}
	})
}

type recordingDNSResponseWriter struct {
	noopDNSResponseWriter
	written []*dnsmessage.Msg
}

func (w *recordingDNSResponseWriter) WriteMsg(msg *dnsmessage.Msg) error {
	w.written = append(w.written, msg)
	return nil
}

func (w *recordingDNSResponseWriter) Write(b []byte) (int, error) {
	msg := new(dnsmessage.Msg)
	if err := msg.Unpack(b); err != nil {
		return 0, err
	}
	w.written = append(w.written, msg)
	return len(b), nil
}

// routedCacheKey is the response cache key that the handler uses for an A query.
func routedCacheKey(t *testing.T, c *DnsController, req *udpRequest, qname string) string {
	t.Helper()
	index, upstream, err := c.runtime().routing.RequestSelect(context.Background(), qname, dnsmessage.TypeA)
	if err != nil {
		t.Fatalf("RequestSelect: %v", err)
	}
	return c.responseCacheKey(c.cacheKey(qname, dnsmessage.TypeA), req, index, upstream)
}

func storeRefreshingStaleDNSCache(t *testing.T, c *DnsController, key, qname string) {
	t.Helper()
	storeFreshDNSCache(t, c, key, qname, dnsmessage.TypeA)
	value, _ := c.dnsCache.Load(key)
	cache := value.(*DnsCache)
	cache.Deadline = time.Now().Add(-30 * time.Second)
	cache.deadlineNano.Store(cache.Deadline.UnixNano())
	cache.refreshing.Store(true)
}

func TestDNSStaleReplyDuringRunningRefreshIsALazyHit(t *testing.T) {
	for _, tc := range []struct {
		name         string
		singleflight bool
	}{{"direct", false}, {"singleflight", true}} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCorpusControllerWithDefaultChooser(t, truncatedTestConfig())
			refreshStarted := make(chan struct{}, 1)
			setTestDnsControllerRuntime(c, func(rt *dnsControllerRuntimeState) {
				rt.optimisticCacheEnabled = true
				rt.optimisticCacheTtl = 120
			})
			setScopedBestDialerChooser(c, func(context.Context, DnsRequestSnapshot, *dns.Upstream) (*dialArgument, error) {
				refreshStarted <- struct{}{}
				return nil, errors.New("no dialer")
			})
			const qname = "refreshing.example.com."
			req := defaultUdpRequest()
			key := routedCacheKey(t, c, req, qname)
			if tc.singleflight {
				beforeSingleflightLeader(c, func() { storeRefreshingStaleDNSCache(t, c, key, qname) })
			} else {
				storeRefreshingStaleDNSCache(t, c, key, qname)
			}

			writer := &recordingDNSResponseWriter{}
			if err := c.HandleWithResponseWriter_(context.Background(), corpusDnsQuery(0x1301, qname, dnsmessage.TypeA), req, writer); err != nil {
				t.Fatalf("HandleWithResponseWriter_: %v", err)
			}

			if len(writer.written) != 1 || len(writer.written[0].Answer) != 1 {
				t.Fatalf("replies = %v, want one stale answer", writer.written)
			}
			counters := c.DnsCountersSnapshot()
			if counters.CacheHitTotal != 1 || counters.CacheLazyHitTotal != 1 {
				t.Fatalf("hits=%d lazy=%d, want 1 and 1", counters.CacheHitTotal, counters.CacheLazyHitTotal)
			}
			select {
			case <-refreshStarted:
				t.Fatal("a second refresh started")
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
}

func TestDNSSuppressedNonPreferredSingleflightReplyIsNotAHit(t *testing.T) {
	c := newCorpusControllerWithDefaultChooser(t, truncatedTestConfig())
	setTestDnsControllerRuntime(c, func(rt *dnsControllerRuntimeState) {
		rt.qtypePrefer = dnsmessage.TypeAAAA
	})
	const qname = "suppress-shared.example.com."
	req := defaultUdpRequest()
	key := routedCacheKey(t, c, req, qname)
	beforeSingleflightLeader(c, func() {
		storeFreshDNSCache(t, c, c.cacheKey(qname, dnsmessage.TypeAAAA), qname, dnsmessage.TypeAAAA)
		storeFreshDNSCache(t, c, key, qname, dnsmessage.TypeA)
	})

	writer := &recordingDNSResponseWriter{}
	if err := c.HandleWithResponseWriter_(context.Background(), corpusDnsQuery(0x1302, qname, dnsmessage.TypeA), req, writer); err != nil {
		t.Fatalf("HandleWithResponseWriter_: %v", err)
	}

	if len(writer.written) != 1 || len(writer.written[0].Answer) != 0 {
		t.Fatalf("replies = %v, want one empty reply", writer.written)
	}
	counters := c.DnsCountersSnapshot()
	if counters.CacheHitTotal != 0 || counters.CacheLazyHitTotal != 0 {
		t.Fatalf("hits=%d lazy=%d, want 0 and 0", counters.CacheHitTotal, counters.CacheLazyHitTotal)
	}
}

func TestDNSLogRecordsSingleflightCacheResultAsCached(t *testing.T) {
	ConfigureDnsLog(true)
	c := newCorpusControllerWithDefaultChooser(t, truncatedTestConfig())
	const qname = "logged.example.com."
	req := defaultUdpRequest()
	key := routedCacheKey(t, c, req, qname)
	beforeSingleflightLeader(c, func() { storeFreshDNSCache(t, c, key, qname, dnsmessage.TypeA) })

	if err := c.HandleWithResponseWriter_(context.Background(), corpusDnsQuery(0x1303, qname, dnsmessage.TypeA), req, &noopDNSResponseWriter{}); err != nil {
		t.Fatalf("HandleWithResponseWriter_: %v", err)
	}

	records := c.DnsLogRecords()
	if len(records) != 1 || !records[0].Cached {
		t.Fatalf("DNS log = %+v, want one cached record", records)
	}
	counters := c.DnsCountersSnapshot()
	if counters.CacheHitTotal != 1 || counters.CacheLazyHitTotal != 0 {
		t.Fatalf("hits=%d lazy=%d, want 1 and 0", counters.CacheHitTotal, counters.CacheLazyHitTotal)
	}
}
