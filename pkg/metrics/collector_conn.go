/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import (
	"github.com/daeuniverse/dae/control"
	"github.com/prometheus/client_golang/prometheus"
)

type ConnCollector struct {
	state *State

	tcpConnectionsActive *prometheus.Desc
	udpEndpointsActive   *prometheus.Desc
	udpTaskQueuesActive  *prometheus.Desc
	connectionsTotal     *prometheus.Desc
	outboundErrorsTotal  *prometheus.Desc
}

// connScrape is what one scrape reads about connections.
type connScrape struct {
	tcpActive, udpEndpoints, udpTaskQueues int
	outbounds                              []control.OutboundCounterSnapshot
}

func NewConnCollector(state *State) *ConnCollector {
	desc := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc("dae_"+name, help, labels, nil)
	}
	return &ConnCollector{
		state:                state,
		tcpConnectionsActive: desc("tcp_connections_active", "The number of currently active TCP connections being proxied"),
		udpEndpointsActive:   desc("udp_endpoints_active", "The number of currently active UDP endpoint associations"),
		udpTaskQueuesActive:  desc("udp_task_queues_active", "The number of currently active UDP task queues"),
		connectionsTotal:     desc("connections_total", "TCP and UDP flows established on the outbound since process start", "group"),
		outboundErrorsTotal:  desc("outbound_errors_total", "Failed dial attempts on the outbound since process start", "group"),
	}
}

func (c *ConnCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.tcpConnectionsActive
	ch <- c.udpEndpointsActive
	ch <- c.udpTaskQueuesActive
	ch <- c.connectionsTotal
	ch <- c.outboundErrorsTotal
}

func (c *ConnCollector) Collect(ch chan<- prometheus.Metric) {
	cp := c.state.GetControlPlane()
	if cp == nil {
		return
	}
	for _, m := range c.convert(readConnScrape(cp)) {
		ch <- m
	}
}

func readConnScrape(cp *control.ControlPlane) connScrape {
	return connScrape{
		tcpActive:     cp.ActiveTCPConnections(),
		udpEndpoints:  control.DefaultUdpEndpointPool.Len(),
		udpTaskQueues: control.DefaultUdpTaskPool.Count(),
		outbounds:     cp.SnapshotOutboundCounters().Outbounds,
	}
}

func (c *ConnCollector) convert(s connScrape) []prometheus.Metric {
	gauge := func(d *prometheus.Desc, v int) prometheus.Metric {
		return prometheus.MustNewConstMetric(d, prometheus.GaugeValue, float64(v))
	}
	counter := func(d *prometheus.Desc, v uint64, group string) prometheus.Metric {
		return prometheus.MustNewConstMetric(d, prometheus.CounterValue, float64(v), group)
	}
	metrics := []prometheus.Metric{
		gauge(c.tcpConnectionsActive, s.tcpActive),
		gauge(c.udpEndpointsActive, s.udpEndpoints),
		gauge(c.udpTaskQueuesActive, s.udpTaskQueues),
	}
	for _, o := range s.outbounds {
		if o.Kind == "builtin" && o.Name == "block" {
			continue // The datapath drops these flows, so the count is always 0.
		}
		group := labelValue(o.Name)
		metrics = append(metrics,
			counter(c.connectionsTotal, o.TotalConnections, group),
			counter(c.outboundErrorsTotal, o.Errors, group),
		)
	}
	return metrics
}
