/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/control"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestCollectMemoryOmitsUnknown(t *testing.T) {
	const (
		current = "dae_cgroup_memory_bytes{}"
		limit   = "dae_cgroup_memory_limit_bytes{}"
		high    = "dae_cgroup_memory_events_total{event=high}"
		oom     = "dae_cgroup_memory_events_total{event=oom}"
		oomKill = "dae_cgroup_memory_events_total{event=oom_kill}"
		ebpf    = "dae_ebpf_memory_bytes{}"
	)
	all := map[string]float64{current: 100, limit: 200, high: 1, oom: 2, oomKill: 3, ebpf: 300}

	for _, tc := range []struct {
		name    string
		unset   func(*control.MemorySnapshot)
		missing []string
	}{
		{"Cgroup", func(m *control.MemorySnapshot) { m.Cgroup = nil }, []string{current, limit, high, oom, oomKill}},
		{"CurrentBytes", func(m *control.MemorySnapshot) { m.Cgroup.CurrentBytes = nil }, []string{current}},
		{"LimitBytes", func(m *control.MemorySnapshot) { m.Cgroup.LimitBytes = nil }, []string{limit}},
		{"LimitUnlimited", func(m *control.MemorySnapshot) {
			m.Cgroup.LimitBytes, m.Cgroup.LimitUnlimited = nil, true
		}, []string{limit}},
		{"Events", func(m *control.MemorySnapshot) { m.Cgroup.Events = nil }, []string{high, oom, oomKill}},
		{"High", func(m *control.MemorySnapshot) { m.Cgroup.Events.High = nil }, []string{high}},
		{"OOM", func(m *control.MemorySnapshot) { m.Cgroup.Events.OOM = nil }, []string{oom}},
		{"OOMKill", func(m *control.MemorySnapshot) { m.Cgroup.Events.OOMKill = nil }, []string{oomKill}},
		{"Kernel", func(m *control.MemorySnapshot) { m.Kernel = nil }, []string{ebpf}},
		{"EbpfBytes", func(m *control.MemorySnapshot) { m.Kernel.EbpfBytes = nil }, []string{ebpf}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := control.MemorySnapshot{
				Cgroup: &control.CgroupMemorySnapshot{
					Scope:        "service",
					CurrentBytes: new(uint64(100)),
					LimitBytes:   new(uint64(200)),
					Events: &control.CgroupMemoryEvents{
						High: new(uint64(1)), OOM: new(uint64(2)), OOMKill: new(uint64(3)),
					},
				},
				Kernel: &control.KernelMemorySnapshot{EbpfBytes: new(uint64(300))},
			}
			tc.unset(&snapshot)
			want := maps.Clone(all)
			for _, key := range tc.missing {
				delete(want, key)
			}

			got := gatherValues(t, metricSlice(NewSystemCollector(nil).convertMemory(snapshot)))

			requireValues(t, got, want)
		})
	}
}

func TestCollectDatapathPartialScan(t *testing.T) {
	const (
		entries  = "dae_ebpf_conn_state_entries{}"
		capacity = "dae_ebpf_conn_state_capacity{}"
	)
	for _, tc := range []struct {
		name    string
		section *control.MapOccupancySnapshot
		want    map[string]float64
	}{
		{"Occupancy nil", &control.MapOccupancySnapshot{Capacity: 64, OccupancyKnown: true},
			map[string]float64{capacity: 64}},
		{"OccupancyKnown false", &control.MapOccupancySnapshot{Occupancy: new(uint64(7)), Capacity: 64},
			map[string]float64{capacity: 64}},
		{"capacity zero", &control.MapOccupancySnapshot{}, map[string]float64{}},
		{"section nil", nil, map[string]float64{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := control.DatapathSnapshot{Ebpf: control.EbpfSnapshot{ConnStateOccupancy: tc.section}}

			got := gatherValues(t, metricSlice(NewSystemCollector(nil).convertDatapath(snapshot)))

			requireValues(t, got, tc.want)
		})
	}
}

func TestRegistryGathersWithoutControlPlane(t *testing.T) {
	reg := NewRegistry(NewState(func() *control.ControlPlane { return nil }))

	if _, err := reg.Gather(); err != nil {
		t.Fatal(err)
	}
}

func TestSystemCollectorExportsAllMetrics(t *testing.T) {
	collector := NewSystemCollector(nil)
	scrape := systemScrape{
		memory: control.MemorySnapshot{
			Cgroup: &control.CgroupMemorySnapshot{
				CurrentBytes: new(uint64(100)),
				LimitBytes:   new(uint64(200)),
				Events: &control.CgroupMemoryEvents{
					High: new(uint64(1)), OOM: new(uint64(2)), OOMKill: new(uint64(3)),
				},
			},
			Kernel: &control.KernelMemorySnapshot{EbpfBytes: new(uint64(300))},
		},
		datapath: control.DatapathSnapshot{Ebpf: control.EbpfSnapshot{
			ConnStateOccupancy: &control.MapOccupancySnapshot{Occupancy: new(uint64(7)), Capacity: 64, OccupancyKnown: true},
			Attachments:        []control.EbpfAttachmentSnapshot{{Interface: "eth0", Direction: "ingress"}},
		}},
		directEnabled: true,
		directStatus:  control.DirectStatsStatus{Attached: true, Hooks: 1},
		direct:        control.DirectStatsCounters{UpBytes: 1000, UpPackets: 10, DownBytes: 2000, DownPackets: 20},
	}
	want := `
# HELP dae_cgroup_memory_bytes Current memory of dae's cgroup; can contain other processes of the same cgroup
# TYPE dae_cgroup_memory_bytes gauge
dae_cgroup_memory_bytes 100
# HELP dae_cgroup_memory_events_total memory.events of dae's cgroup; can contain other processes of the same cgroup
# TYPE dae_cgroup_memory_events_total counter
dae_cgroup_memory_events_total{event="high"} 1
dae_cgroup_memory_events_total{event="oom"} 2
dae_cgroup_memory_events_total{event="oom_kill"} 3
# HELP dae_cgroup_memory_limit_bytes Memory limit of dae's cgroup, which can contain other processes; absent when unlimited
# TYPE dae_cgroup_memory_limit_bytes gauge
dae_cgroup_memory_limit_bytes 200
# HELP dae_direct_bytes_total Link-layer bytes of kernel-direct traffic; do not add to the user-space payload bytes of dae_runtime_*
# TYPE dae_direct_bytes_total counter
dae_direct_bytes_total{direction="down"} 2000
dae_direct_bytes_total{direction="up"} 1000
# HELP dae_direct_packets_total Kernel packet structures (skb) of kernel-direct traffic; can be fewer than the packets on the wire
# TYPE dae_direct_packets_total counter
dae_direct_packets_total{direction="down"} 20
dae_direct_packets_total{direction="up"} 10
# HELP dae_ebpf_conn_state_capacity Capacity of the eBPF connection-state map
# TYPE dae_ebpf_conn_state_capacity gauge
dae_ebpf_conn_state_capacity 64
# HELP dae_ebpf_conn_state_entries Entries in the eBPF connection-state map
# TYPE dae_ebpf_conn_state_entries gauge
dae_ebpf_conn_state_entries 7
# HELP dae_ebpf_hooks_attached TC programs that dae records as attached; does not prove that a filter is still in the kernel
# TYPE dae_ebpf_hooks_attached gauge
dae_ebpf_hooks_attached{direction="ingress",interface="eth0"} 1
# HELP dae_ebpf_memory_bytes Kernel memory charged to the eBPF maps and programs of dae
# TYPE dae_ebpf_memory_bytes gauge
dae_ebpf_memory_bytes 300
`

	err := testutil.CollectAndCompare(metricSlice(collector.convert(scrape)), strings.NewReader(want))

	if err != nil {
		t.Fatal(err)
	}
}

func TestSystemCollectorZeroValueControlPlane(t *testing.T) {
	state := NewState(func() *control.ControlPlane { return &control.ControlPlane{} })

	got := gatherValues(t, NewSystemCollector(state))

	for series := range got {
		if strings.HasPrefix(series, "dae_direct_") || strings.HasPrefix(series, "dae_ebpf_conn_state_") {
			t.Errorf("unexpected series %s", series)
		}
	}
}

func TestCollectHooksWithoutInterface(t *testing.T) {
	snapshot := control.DatapathSnapshot{Ebpf: control.EbpfSnapshot{Attachments: []control.EbpfAttachmentSnapshot{
		{Name: "tproxy@1", Interface: "eth0", Direction: "ingress"},
		{Name: "observer@2", Interface: "eth0", Direction: "ingress"},
		{Name: "peer", Hook: "dae-netns", Direction: "egress"},
	}}}

	got := gatherValues(t, metricSlice(NewSystemCollector(nil).convertDatapath(snapshot)))

	requireValues(t, got, map[string]float64{
		"dae_ebpf_hooks_attached{direction=ingress,interface=eth0}":     2,
		"dae_ebpf_hooks_attached{direction=egress,interface=dae-netns}": 1,
	})
}

// Two names that become equal after the UTF-8 repair must share one series, or
// the scrape fails.
func TestCollectHooksMergesInvalidNames(t *testing.T) {
	snapshot := control.DatapathSnapshot{Ebpf: control.EbpfSnapshot{Attachments: []control.EbpfAttachmentSnapshot{
		{Hook: "h\xff", Direction: "in\xff"},
		{Hook: "h\xfe", Direction: "in\xfe"},
		{Interface: "if\xff", Direction: "egress"},
	}}}

	got := gatherValues(t, metricSlice(NewSystemCollector(nil).convertDatapath(snapshot)))

	requireValues(t, got, map[string]float64{
		"dae_ebpf_hooks_attached{direction=in\uFFFD,interface=h\uFFFD}": 2,
		"dae_ebpf_hooks_attached{direction=egress,interface=if\uFFFD}":  1,
	})
}

func TestCollectDirectSkipsPartialRead(t *testing.T) {
	attached := control.DirectStatsStatus{Attached: true, Hooks: 1}
	counters := control.DirectStatsCounters{UpBytes: 1000, UpPackets: 10, DownBytes: 2000, DownPackets: 20}
	series := func(upBytes, upPackets, downBytes, downPackets float64) map[string]float64 {
		return map[string]float64{
			"dae_direct_bytes_total{direction=up}":     upBytes,
			"dae_direct_packets_total{direction=up}":   upPackets,
			"dae_direct_bytes_total{direction=down}":   downBytes,
			"dae_direct_packets_total{direction=down}": downPackets,
		}
	}
	for _, tc := range []struct {
		name     string
		enabled  bool
		status   control.DirectStatsStatus
		counters control.DirectStatsCounters
		err      error
		want     map[string]float64
	}{
		{"off", false, attached, counters, nil, map[string]float64{}},
		{"not attached", true, control.DirectStatsStatus{}, counters, nil, map[string]float64{}},
		{"off with read error", false, attached, counters, errors.New("map closed"), map[string]float64{}},
		{"not attached with read error", true, control.DirectStatsStatus{}, counters, errors.New("map closed"), map[string]float64{}},
		{"real zero", true, attached, control.DirectStatsCounters{}, nil, series(0, 0, 0, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := gatherValues(t, metricSlice(
				NewSystemCollector(nil).convertDirect(tc.enabled, tc.status, tc.counters, tc.err)))

			requireValues(t, got, tc.want)
		})
	}

	t.Run("read error", func(t *testing.T) {
		c := NewSystemCollector(nil)
		metrics := c.convertMemory(control.MemorySnapshot{
			Kernel: &control.KernelMemorySnapshot{EbpfBytes: new(uint64(300))},
		})
		metrics = append(metrics, c.convertDirect(true, attached, counters, errors.New("map closed"))...)
		reg := prometheus.NewRegistry()
		reg.MustRegister(metricSlice(metrics))

		families, err := reg.Gather()

		if err == nil || !strings.Contains(err.Error(), "read direct counters: map closed") {
			t.Fatalf("Gather error = %v, want the cause of the read error", err)
		}
		if len(families) != 1 || families[0].GetName() != "dae_ebpf_memory_bytes" {
			t.Fatalf("families = %v, want only dae_ebpf_memory_bytes", families)
		}
	})
}
