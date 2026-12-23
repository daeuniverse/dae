/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import (
	"fmt"
	"slices"

	"github.com/daeuniverse/dae/control"
	"github.com/prometheus/client_golang/prometheus"
)

// systemScrape is what one scrape reads about memory, the datapath and direct traffic.
type systemScrape struct {
	memory        control.MemorySnapshot
	datapath      control.DatapathSnapshot
	directEnabled bool
	directStatus  control.DirectStatsStatus
	direct        control.DirectStatsCounters
	directErr     error
}

type SystemCollector struct {
	state *State

	cgroupBytes, cgroupLimit, cgroupEvents *prometheus.Desc
	ebpfBytes, connEntries, connCapacity   *prometheus.Desc
	hooks, directBytes, directPackets      *prometheus.Desc
}

func NewSystemCollector(state *State) *SystemCollector {
	desc := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc("dae_"+name, help, labels, nil)
	}
	return &SystemCollector{
		state:        state,
		cgroupBytes:  desc("cgroup_memory_bytes", "Current memory of dae's cgroup; can contain other processes of the same cgroup"),
		cgroupLimit:  desc("cgroup_memory_limit_bytes", "Memory limit of dae's cgroup, which can contain other processes; absent when unlimited"),
		cgroupEvents: desc("cgroup_memory_events_total", "memory.events of dae's cgroup; can contain other processes of the same cgroup", "event"),
		ebpfBytes:    desc("ebpf_memory_bytes", "Kernel memory charged to the eBPF maps and programs of dae"),
		connEntries:  desc("ebpf_conn_state_entries", "Entries in the eBPF connection-state map"),
		connCapacity: desc("ebpf_conn_state_capacity", "Capacity of the eBPF connection-state map"),
		hooks: desc("ebpf_hooks_attached",
			"TC programs that dae records as attached; does not prove that a filter is still in the kernel",
			"interface", "direction"),
		directBytes: desc("direct_bytes_total",
			"Link-layer bytes of kernel-direct traffic; do not add to the user-space payload bytes of dae_runtime_*",
			"direction"),
		directPackets: desc("direct_packets_total",
			"Kernel packet structures (skb) of kernel-direct traffic; can be fewer than the packets on the wire",
			"direction"),
	}
}

func (c *SystemCollector) convertMemory(m control.MemorySnapshot) []prometheus.Metric {
	var metrics []prometheus.Metric
	if cg := m.Cgroup; cg != nil {
		metrics = appendKnown(metrics, c.cgroupBytes, prometheus.GaugeValue, cg.CurrentBytes)
		metrics = appendKnown(metrics, c.cgroupLimit, prometheus.GaugeValue, cg.LimitBytes)
		if e := cg.Events; e != nil {
			metrics = appendKnown(metrics, c.cgroupEvents, prometheus.CounterValue, e.High, "high")
			metrics = appendKnown(metrics, c.cgroupEvents, prometheus.CounterValue, e.OOM, "oom")
			metrics = appendKnown(metrics, c.cgroupEvents, prometheus.CounterValue, e.OOMKill, "oom_kill")
		}
	}
	if m.Kernel != nil {
		metrics = appendKnown(metrics, c.ebpfBytes, prometheus.GaugeValue, m.Kernel.EbpfBytes)
	}
	return metrics
}

// appendKnown adds nothing for a nil value: unknown data must not read as 0.
func appendKnown(metrics []prometheus.Metric, d *prometheus.Desc, t prometheus.ValueType, v *uint64, labels ...string) []prometheus.Metric {
	if v == nil {
		return metrics
	}
	return append(metrics, prometheus.MustNewConstMetric(d, t, float64(*v), labels...))
}

func (c *SystemCollector) convertDatapath(d control.DatapathSnapshot) []prometheus.Metric {
	var metrics []prometheus.Metric
	if occ := d.Ebpf.ConnStateOccupancy; occ != nil {
		if occ.OccupancyKnown {
			metrics = appendKnown(metrics, c.connEntries, prometheus.GaugeValue, occ.Occupancy)
		}
		if occ.Capacity > 0 {
			metrics = appendKnown(metrics, c.connCapacity, prometheus.GaugeValue, &occ.Capacity)
		}
	}

	// Repair the names before the grouping: two raw names can become one label.
	type hook struct{ iface, direction string }
	hooks := make(map[hook]uint64)
	for _, a := range d.Ebpf.Attachments {
		iface := a.Interface
		if iface == "" {
			iface = a.Hook // A hook in the network namespace of dae has no interface.
		}
		hooks[hook{labelValue(iface), labelValue(a.Direction)}]++
	}
	for h, n := range hooks {
		metrics = appendKnown(metrics, c.hooks, prometheus.GaugeValue, &n, h.iface, h.direction)
	}
	return metrics
}

func (c *SystemCollector) convertDirect(enabled bool, status control.DirectStatsStatus,
	counters control.DirectStatsCounters, err error) []prometheus.Metric {
	if !enabled || !status.Attached {
		return nil
	}
	// A partial read gives smaller totals, which rate() treats as a counter reset.
	if err != nil {
		err = fmt.Errorf("read direct counters: %w", err)
		return []prometheus.Metric{prometheus.NewInvalidMetric(c.directBytes, err)}
	}
	counter := func(d *prometheus.Desc, v uint64, direction string) prometheus.Metric {
		return prometheus.MustNewConstMetric(d, prometheus.CounterValue, float64(v), direction)
	}
	return []prometheus.Metric{
		counter(c.directBytes, counters.UpBytes, "up"),
		counter(c.directBytes, counters.DownBytes, "down"),
		counter(c.directPackets, counters.UpPackets, "up"),
		counter(c.directPackets, counters.DownPackets, "down"),
	}
}

func (c *SystemCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{
		c.cgroupBytes, c.cgroupLimit, c.cgroupEvents, c.ebpfBytes, c.connEntries,
		c.connCapacity, c.hooks, c.directBytes, c.directPackets,
	} {
		ch <- d
	}
}

func (c *SystemCollector) Collect(ch chan<- prometheus.Metric) {
	cp := c.state.GetControlPlane()
	if cp == nil {
		return
	}
	for _, m := range c.convert(readSystemScrape(cp)) {
		ch <- m
	}
}

func readSystemScrape(cp *control.ControlPlane) systemScrape {
	s := systemScrape{
		memory:        cp.MemorySnapshot(),
		datapath:      cp.SnapshotDatapath(), // Scans the connection table: call it one time only.
		directEnabled: control.DirectStatsEnabled(),
	}
	if s.directEnabled {
		s.directStatus = cp.DirectStatsStatus()
		s.direct, s.directErr = cp.DirectStatsSnapshot()
	}
	return s
}

func (c *SystemCollector) convert(s systemScrape) []prometheus.Metric {
	return slices.Concat(
		c.convertMemory(s.memory),
		c.convertDatapath(s.datapath),
		c.convertDirect(s.directEnabled, s.directStatus, s.direct, s.directErr),
	)
}
