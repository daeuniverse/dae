/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import (
	"context"
	"io"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/daeuniverse/dae/control"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
)

func TestDialerMetricNameSuffixesDuplicates(t *testing.T) {
	seen := make(map[string]int)
	got := []string{
		dialerMetricName(seen, "HK 01"),
		dialerMetricName(seen, "JP 01"),
		dialerMetricName(seen, "HK 01"),
		dialerMetricName(seen, "HK 01"),
	}
	want := []string{"HK 01", "JP 01", "HK 01 #2", "HK 01 #3"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("name %d = %q, want %q (all: %q)", i, got[i], want[i], got)
		}
	}
}

// TestDialerMetricNetworkTypesAreDistinct pins one series per health
// collection: tcp4(DNS)/tcp6(DNS) alias tcp4/tcp6 and must not be exported.
func TestDialerMetricNetworkTypesAreDistinct(t *testing.T) {
	want := map[string]bool{
		"tcp4": true, "tcp6": true,
		"udp4(DNS)": true, "udp6(DNS)": true,
		"udp4": true, "udp6": true,
	}
	indexes := make(map[int]string)
	for _, typ := range dialerMetricNetworkTypes {
		label := typ.String()
		if !want[label] {
			t.Fatalf("unexpected network label %q", label)
		}
		delete(want, label)
		if prev, ok := indexes[typ.Index()]; ok {
			t.Fatalf("%q and %q share collection index %d", prev, label, typ.Index())
		}
		indexes[typ.Index()] = label
	}
	if len(want) != 0 {
		t.Fatalf("missing network labels: %v", want)
	}
}

// metricSlice exports converted metrics through a registry.
type metricSlice []prometheus.Metric

func (metricSlice) Describe(chan<- *prometheus.Desc) {}

func (m metricSlice) Collect(ch chan<- prometheus.Metric) {
	for _, metric := range m {
		ch <- metric
	}
}

// gatherValues gathers the collectors and returns "name{label=value,...}" to
// gauge or counter value, or to the sample count for a histogram.
func gatherValues(t *testing.T, collectors ...prometheus.Collector) map[string]float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	for _, c := range collectors {
		reg.MustRegister(c)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]float64{}
	for _, family := range families {
		for _, m := range family.GetMetric() {
			labels := make([]string, 0, len(m.GetLabel()))
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetName()+"="+l.GetValue())
			}
			values[family.GetName()+"{"+strings.Join(labels, ",")+"}"] =
				m.GetGauge().GetValue() + m.GetCounter().GetValue() + float64(m.GetHistogram().GetSampleCount())
		}
	}
	return values
}

func requireValues(t *testing.T, got, want map[string]float64) {
	t.Helper()
	if !maps.Equal(got, want) {
		t.Fatalf("series = %v\nwant %v", got, want)
	}
}

func TestCollectDialerConvertsSnapshot(t *testing.T) {
	got := gatherValues(t, metricSlice(NewDialerCollector(nil).convert([]groupSample{{
		name: "g",
		nodes: []nodeSample{{name: "n", networks: []networkSample{
			{network: "tcp4", alive: true, hasLast: true, last: 1500 * time.Millisecond, avg10: 2 * time.Second, movingAvg: 3 * time.Second, checks: 7, failures: 4},
			{network: "udp4", last: time.Second},
		}}},
		alive: map[string]int{"tcp4": 1},
	}})))

	requireValues(t, got, map[string]float64{
		"dae_dialer_alive{dialer=n,group=g,network=tcp4}":                      1,
		"dae_dialer_latency_last_seconds{dialer=n,group=g,network=tcp4}":       1.5,
		"dae_dialer_latency_avg10_seconds{dialer=n,group=g,network=tcp4}":      2,
		"dae_dialer_latency_moving_avg_seconds{dialer=n,group=g,network=tcp4}": 3,
		"dae_health_check_total{dialer=n,group=g,network=tcp4}":                7,
		"dae_health_check_failure_total{dialer=n,group=g,network=tcp4}":        4,
		"dae_dialer_alive{dialer=n,group=g,network=udp4}":                      0,
		"dae_dialer_latency_avg10_seconds{dialer=n,group=g,network=udp4}":      0,
		"dae_dialer_latency_moving_avg_seconds{dialer=n,group=g,network=udp4}": 0,
		"dae_health_check_total{dialer=n,group=g,network=udp4}":                0,
		"dae_health_check_failure_total{dialer=n,group=g,network=udp4}":        0,
		"dae_group_alive_dialers_total{group=g,network=tcp4}":                  1,
	})
}

func TestDialerMetricNamesAreUnique(t *testing.T) {
	node := func(name string, checks uint64) nodeSample {
		return nodeSample{name: name, networks: []networkSample{{network: "tcp4", checks: checks}}}
	}
	got := gatherValues(t, metricSlice(NewDialerCollector(nil).convert([]groupSample{{
		name:  "g",
		nodes: []nodeSample{node("a", 1), node("a #2", 2), node("a", 3)},
	}})))

	for series, want := range map[string]float64{
		"dae_health_check_total{dialer=a,group=g,network=tcp4}":    1,
		"dae_health_check_total{dialer=a #2,group=g,network=tcp4}": 2,
		"dae_health_check_total{dialer=a #3,group=g,network=tcp4}": 3,
	} {
		if got[series] != want {
			t.Fatalf("%s = %v, want %v (all: %v)", series, got[series], want, got)
		}
	}
}

func TestReadDialerScrape(t *testing.T) {
	log := logrus.New()
	log.SetOutput(io.Discard)
	option := &dialer.GlobalOption{Log: log, CheckInterval: time.Minute}
	d := dialer.NewDialerContext(context.Background(), direct.SymmetricDirect, option,
		dialer.InstanceOption{DisableCheck: true}, &dialer.Property{Property: D.Property{Name: "n"}})
	t.Cleanup(func() { _ = d.Close() })
	group := outbound.NewDialerGroup(option, "g", []*dialer.Dialer{d}, []*dialer.Annotation{{}},
		outbound.DialerSelectionPolicy{Policy: consts.DialerSelectionPolicy_Random},
		func(bool, *dialer.NetworkType, bool) {})
	t.Cleanup(func() { _ = group.Close() })

	got := gatherValues(t, metricSlice(NewDialerCollector(nil).convert(
		readDialerScrape([]*outbound.DialerGroup{nil, group}))))

	// A closed group and a closed dialer must not panic a late scrape.
	defer func() {
		_ = group.Close()
		_ = d.Close()
		readDialerScrape([]*outbound.DialerGroup{group})
	}()

	// A new node is alive, has no last latency, and has no check yet.
	want := map[string]float64{}
	for _, network := range []string{"tcp4", "tcp6", "udp4(DNS)", "udp6(DNS)", "udp4", "udp6"} {
		labels := "{dialer=n,group=g,network=" + network + "}"
		want["dae_dialer_alive"+labels] = 1
		want["dae_dialer_latency_avg10_seconds"+labels] = 0
		want["dae_dialer_latency_moving_avg_seconds"+labels] = 0
		want["dae_health_check_total"+labels] = 0
		want["dae_health_check_failure_total"+labels] = 0
		want["dae_group_alive_dialers_total{group=g,network="+network+"}"] = 1
	}
	requireValues(t, got, want)
}

func TestDialerCollectorWithZeroControlPlaneExportsNothing(t *testing.T) {
	plane := &control.ControlPlane{}
	got := gatherValues(t, NewDialerCollector(NewState(func() *control.ControlPlane { return plane })))

	requireValues(t, got, map[string]float64{})
}
