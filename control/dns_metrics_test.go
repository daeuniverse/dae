/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"context"
	"errors"
	"maps"
	"math"
	"net"
	"slices"
	"strings"
	"testing"

	componentdns "github.com/daeuniverse/dae/component/dns"
	dnsmessage "github.com/miekg/dns"
	"github.com/sirupsen/logrus"
)

type noopDNSResponseWriter struct{}

func (w *noopDNSResponseWriter) LocalAddr() net.Addr  { return nil }
func (w *noopDNSResponseWriter) RemoteAddr() net.Addr { return nil }
func (w *noopDNSResponseWriter) WriteMsg(*dnsmessage.Msg) error {
	return nil
}
func (w *noopDNSResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *noopDNSResponseWriter) Close() error                { return nil }
func (w *noopDNSResponseWriter) TsigStatus() error           { return nil }
func (w *noopDNSResponseWriter) TsigTimersOnly(bool)         {}
func (w *noopDNSResponseWriter) Hijack()                     {}

func TestDnsLatencyHistogramSnapshotMonotonic(t *testing.T) {
	h := newDnsLatencyHistogram()
	h.Observe(0.001)
	h.Observe(0.2)
	h.Observe(6)

	snapshot := h.Snapshot()
	if snapshot.Count != 3 {
		t.Fatalf("unexpected histogram count: got=%d want=3", snapshot.Count)
	}
	expectedSum := 6.201
	if diff := math.Abs(snapshot.Sum - expectedSum); diff > 1e-9 {
		t.Fatalf("unexpected histogram sum: got=%f want=%f diff=%f", snapshot.Sum, expectedSum, diff)
	}

	var prev uint64
	for i, bound := range dnsLatencyHistogramBounds {
		cur := snapshot.Buckets[bound]
		if i > 0 && cur < prev {
			t.Fatalf("histogram cumulative buckets must be monotonic: bound=%f cur=%d prev=%d", bound, cur, prev)
		}
		prev = cur
	}
	lastBound := dnsLatencyHistogramBounds[len(dnsLatencyHistogramBounds)-1]
	if got := snapshot.Buckets[lastBound]; got != 2 {
		t.Fatalf("unexpected last finite bucket count: got=%d want=2", got)
	}
}

func TestDnsControllerRejectCounter(t *testing.T) {
	c := &DnsController{
		log: logrus.New(),
		dnsControllerStore: &dnsControllerStore{
			dnsResponseLatency: newDnsLatencyHistogram(),
		},
	}
	writer := &noopDNSResponseWriter{}

	rejectMsg := new(dnsmessage.Msg)
	rejectMsg.SetQuestion("reject.example.", dnsmessage.TypeA)
	if err := c.sendRejectWithResponseWriter_(rejectMsg, nil, writer); err != nil {
		t.Fatalf("sendRejectWithResponseWriter_: %v", err)
	}

	counters := c.DnsCountersSnapshot()
	if counters.RejectedTotal != 1 {
		t.Fatalf("unexpected rejected counter: got=%d want=1", counters.RejectedTotal)
	}
	if counters.CacheLazyHitTotal != 0 {
		t.Fatalf("unexpected lazy cache hit counter: got=%d want=0", counters.CacheLazyHitTotal)
	}
	if counters.RefusedTotal != 0 {
		t.Fatalf("unexpected refused counter: got=%d want=0", counters.RefusedTotal)
	}
}

func TestDnsControllerUpstreamSnapshot(t *testing.T) {
	c := &DnsController{dnsControllerStore: &dnsControllerStore{dnsResponseLatency: newDnsLatencyHistogram()}}
	metric := c.getOrCreateDnsUpstreamMetric("udp://1.1.1.1:53")
	metric.queryTotal.Add(2)
	metric.errTotal.Add(1)
	metric.inFlight.Add(3)
	metric.latency.Observe(0.01)
	metric.latency.Observe(0.02)

	snapshot := c.DnsUpstreamSnapshot()
	entry, ok := snapshot["udp://1.1.1.1:53"]
	if !ok {
		t.Fatal("missing upstream snapshot")
	}
	if entry.QueryTotal != 2 {
		t.Fatalf("unexpected upstream query total: got=%d want=2", entry.QueryTotal)
	}
	if entry.ErrTotal != 1 {
		t.Fatalf("unexpected upstream err total: got=%d want=1", entry.ErrTotal)
	}
	if entry.InFlight != 3 {
		t.Fatalf("unexpected upstream in-flight: got=%d want=3", entry.InFlight)
	}
	if entry.Latency.Count != 2 {
		t.Fatalf("unexpected upstream latency count: got=%d want=2", entry.Latency.Count)
	}
}

func TestDnsControllerHandleWithResponseWriterCountsQuery(t *testing.T) {
	c := &DnsController{
		log: logrus.New(),
		dnsControllerStore: &dnsControllerStore{
			dnsResponseLatency: newDnsLatencyHistogram(),
		},
	}
	msg := new(dnsmessage.Msg)
	msg.SetQuestion("query.example.", dnsmessage.TypeA)

	if err := c.HandleWithResponseWriter_(context.Background(), msg, nil, nil); err == nil {
		t.Fatal("expected error when routing is nil")
	}

	counters := c.DnsCountersSnapshot()
	if counters.QueryTotal != 1 {
		t.Fatalf("unexpected query total: got=%d want=1", counters.QueryTotal)
	}
	latency := c.DnsResponseLatencySnapshot()
	if latency.Count != 1 {
		t.Fatalf("unexpected response latency count: got=%d want=1", latency.Count)
	}
}

func TestDnsControllerConcurrencyInfo(t *testing.T) {
	c := &DnsController{dnsControllerStore: &dnsControllerStore{}}
	c.dnsConcurrencyInFlight.Add(2)

	if inUse := c.ConcurrencyInUse(); inUse != 2 {
		t.Fatalf("unexpected concurrency in-use: got=%d want=2", inUse)
	}
}

// exchangeTestController answers each forward with forward and accepts the reply.
func exchangeTestController(t *testing.T, forward func() (*dnsmessage.Msg, error)) *DnsController {
	t.Helper()
	installCorpusDnsForwarderFactory(t, func(_ *componentdns.Upstream, _ dialArgument, _ *logrus.Logger) (DnsForwarder, error) {
		return &stubDnsForwarder{forward: func(context.Context, []byte) (*dnsmessage.Msg, error) {
			return forward()
		}}, nil
	})
	return newCorpusControllerWithDefaultChooser(t, truncatedTestConfig())
}

func exchangeTestQuery(t *testing.T) []byte {
	t.Helper()
	data, err := corpusDnsQuery(0x1201, "metric.test.", dnsmessage.TypeA).Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	return data
}

func TestDnsUpstreamMetricLabelOmitsPath(t *testing.T) {
	doh := func(host, path string) *componentdns.Upstream {
		return &componentdns.Upstream{Scheme: "https", Hostname: host, Port: 443, Path: path}
	}
	for _, tc := range []struct {
		name      string
		upstreams []*componentdns.Upstream
		label     string
	}{
		{"DoH with a path", []*componentdns.Upstream{doh("doh.example", "/dns-query/secret-token")}, "https://doh.example:443"},
		{"two paths on one host", []*componentdns.Upstream{doh("doh.example", "/a"), doh("doh.example", "/b")}, "https://doh.example:443"},
		{"IPv6 host", []*componentdns.Upstream{doh("2001:db8::1", "/dns-query")}, "https://[2001:db8::1]:443"},
		{"plain UDP upstream", []*componentdns.Upstream{{Scheme: "udp", Hostname: "192.0.2.53", Port: 53}}, "udp://192.0.2.53:53"},
		{"asis", []*componentdns.Upstream{nil}, "asis"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := exchangeTestController(t, func() (*dnsmessage.Msg, error) {
				return dnsAResponseMsg("metric.test.", "203.0.113.7"), nil
			})
			for _, upstream := range tc.upstreams {
				if _, err := c.resolveDNSUpstream(context.Background(), 0, defaultUdpRequest(), exchangeTestQuery(t), upstream); err != nil {
					t.Fatalf("resolveDNSUpstream: %v", err)
				}
			}
			snapshot := c.DnsUpstreamSnapshot()
			if len(snapshot) != 1 || snapshot[tc.label].QueryTotal != uint64(len(tc.upstreams)) {
				t.Fatalf("upstream series = %v, want only %q with %d queries", slices.Collect(maps.Keys(snapshot)), tc.label, len(tc.upstreams))
			}
		})
	}
}

func TestDnsUpstreamErrorKeepsFullAddress(t *testing.T) {
	c := exchangeTestController(t, func() (*dnsmessage.Msg, error) {
		return dnsAResponseMsg("other.test.", "203.0.113.7"), nil
	})
	upstream := &componentdns.Upstream{Scheme: "https", Hostname: "doh.example", Port: 443, Path: "/dns-query/secret-token"}

	_, err := c.resolveDNSUpstream(context.Background(), 0, defaultUdpRequest(), exchangeTestQuery(t), upstream)

	if err == nil || !strings.Contains(err.Error(), "https://doh.example:443/dns-query/secret-token") {
		t.Fatalf("error = %v, want the full upstream address", err)
	}
	if got := c.DnsUpstreamSnapshot()["https://doh.example:443"].ErrTotal; got != 1 {
		t.Fatalf("upstream err = %d, want 1", got)
	}
}

func TestDnsQueryOverTheConcurrencyLimitIsCountedAsRefused(t *testing.T) {
	c := newMetricsTestController(t)
	c.concurrencyLimiter = make(chan struct{}, 1)
	c.concurrencyLimiter <- struct{}{}

	err := c.HandleWithResponseWriter_(context.Background(),
		corpusDnsQuery(0x1203, "metric.test.", dnsmessage.TypeA), defaultUdpRequest(), &noopDNSResponseWriter{})

	if !errors.Is(err, ErrDNSQueryConcurrencyLimitExceeded) {
		t.Fatalf("error = %v, want the concurrency limit error", err)
	}
	counters := c.DnsCountersSnapshot()
	if counters.RefusedTotal != 1 || counters.QueryTotal != 1 {
		t.Fatalf("refused=%d query=%d, want 1 and 1", counters.RefusedTotal, counters.QueryTotal)
	}
}

func TestDnsDialerSelectionFailureCreatesNoUpstreamSeries(t *testing.T) {
	c := newCorpusDnsController(t, truncatedTestConfig())
	setScopedBestDialerChooser(c, func(context.Context, DnsRequestSnapshot, *componentdns.Upstream) (*dialArgument, error) {
		return nil, errors.New("no dialer")
	})

	if _, err := c.resolveDNSUpstream(context.Background(), 0, defaultUdpRequest(), exchangeTestQuery(t), nil); err == nil {
		t.Fatal("expected the dialer selection error")
	}

	if got := c.DnsUpstreamSnapshot(); len(got) != 0 {
		t.Fatalf("upstream series = %v, want none", got)
	}
}

func TestDnsSnapshotsOfNilController(t *testing.T) {
	for name, c := range map[string]*DnsController{"nil controller": nil, "nil store": {}} {
		t.Run(name, func(t *testing.T) {
			if got := c.DnsCountersSnapshot(); got != (DnsCountersSnapshot{}) {
				t.Fatalf("counters = %+v, want zero", got)
			}
			if got := c.DnsResponseLatencySnapshot(); got.Count != 0 || got.Sum != 0 || len(got.Buckets) != 0 {
				t.Fatalf("latency = %+v, want zero", got)
			}
			if got := c.DnsUpstreamSnapshot(); len(got) != 0 {
				t.Fatalf("upstreams = %v, want none", got)
			}
			if c.ConcurrencyInUse() != 0 || c.ForwarderCacheInfo() != 0 {
				t.Fatal("gauges of a controller without a store must be 0")
			}
		})
	}
}

func TestDnsInFlightReturnsToZero(t *testing.T) {
	for _, tc := range []struct {
		name    string
		forward func() (*dnsmessage.Msg, error)
		wantErr bool
		panics  bool
	}{
		{name: "upstream success", forward: func() (*dnsmessage.Msg, error) {
			return dnsAResponseMsg("metric.test.", "203.0.113.7"), nil
		}},
		{name: "upstream error", wantErr: true, forward: func() (*dnsmessage.Msg, error) {
			return nil, errors.New("upstream down")
		}},
		{name: "panicking forwarder", panics: true, forward: func() (*dnsmessage.Msg, error) {
			panic("forwarder panic")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c *DnsController
			var during, duringUpstream int
			c = exchangeTestController(t, func() (*dnsmessage.Msg, error) {
				during = c.ConcurrencyInUse()
				duringUpstream = int(c.DnsUpstreamSnapshot()["asis"].InFlight)
				return tc.forward()
			})

			func() {
				defer func() {
					if recovered := recover(); (recovered != nil) != tc.panics {
						t.Errorf("recovered = %v, want panic %v", recovered, tc.panics)
					}
				}()
				err := c.HandleWithResponseWriter_(context.Background(),
					corpusDnsQuery(0x1202, "metric.test.", dnsmessage.TypeA), defaultUdpRequest(), &noopDNSResponseWriter{})
				if (err != nil) != tc.wantErr {
					t.Errorf("error = %v, want error %v", err, tc.wantErr)
				}
			}()

			if during != 1 || duringUpstream != 1 {
				t.Fatalf("during the forward: concurrency=%d upstream=%d, want 1 and 1", during, duringUpstream)
			}
			upstream := c.DnsUpstreamSnapshot()["asis"]
			if tc.wantErr && upstream.ErrTotal != 1 {
				t.Fatalf("upstream err = %d, want 1", upstream.ErrTotal)
			}
			if c.ConcurrencyInUse() != 0 || upstream.InFlight != 0 {
				t.Fatalf("after the forward: concurrency=%d upstream=%d, want 0 and 0", c.ConcurrencyInUse(), upstream.InFlight)
			}
		})
	}
}
