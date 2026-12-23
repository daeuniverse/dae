/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import (
	"fmt"
	"time"

	"github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/prometheus/client_golang/prometheus"
)

// dialerMetricNetworkTypes lists each health collection one time. tcp4(DNS) and
// tcp6(DNS) share the tcp4 and tcp6 collections, so they would duplicate them.
var dialerMetricNetworkTypes = func() (types [6]*dialer.NetworkType) {
	for i, key := range dialer.StandardHealthKeys() {
		types[i] = key.NetworkType()
	}
	return types
}()

// dialerMetricName gives each node of a group its own name, because Prometheus
// drops data with a duplicate label set. seen is per group.
func dialerMetricName(seen map[string]int, name string) string {
	unique := name
	for seen[unique] > 0 {
		seen[name]++
		unique = fmt.Sprintf("%s #%d", name, seen[name])
	}
	seen[unique]++
	return unique
}

type DialerCollector struct {
	state *State

	dialerAlive            *prometheus.Desc
	dialerLatencyLast      *prometheus.Desc
	dialerLatencyAvg10     *prometheus.Desc
	dialerLatencyMovingAvg *prometheus.Desc
	healthCheckTotal       *prometheus.Desc
	healthCheckFailure     *prometheus.Desc
	groupAliveDialers      *prometheus.Desc
}

// groupSample is what one scrape reads from one outbound group.
type groupSample struct {
	name  string
	nodes []nodeSample
	alive map[string]int // network to number of alive dialers
}

type nodeSample struct {
	name     string
	networks []networkSample
}

type networkSample struct {
	network                string
	alive, hasLast         bool
	last, avg10, movingAvg time.Duration
	checks, failures       uint64
}

func NewDialerCollector(state *State) *DialerCollector {
	desc := func(name, help string, labels ...string) *prometheus.Desc {
		return prometheus.NewDesc("dae_"+name, help, labels, nil)
	}
	node := []string{"group", "dialer", "network"}
	return &DialerCollector{
		state:                  state,
		dialerAlive:            desc("dialer_alive", "Whether the dialer is alive (1 = alive, 0 = dead)", node...),
		dialerLatencyLast:      desc("dialer_latency_last_seconds", "Latency of the most recent successful health check in seconds; not emitted when the last health check failed, or before the first one", node...),
		dialerLatencyAvg10:     desc("dialer_latency_avg10_seconds", "The average latency of the last 10 successful health checks in seconds", node...),
		dialerLatencyMovingAvg: desc("dialer_latency_moving_avg_seconds", "The exponentially weighted moving average latency in seconds", node...),
		healthCheckTotal:       desc("health_check_total", "Total number of dialer connectivity health checks that produced a verdict (success or failure)", node...),
		healthCheckFailure:     desc("health_check_failure_total", "Total number of failed dialer connectivity health checks", node...),
		groupAliveDialers:      desc("group_alive_dialers_total", "The number of currently alive dialers in the group", "group", "network"),
	}
}

func (c *DialerCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.dialerAlive
	ch <- c.dialerLatencyLast
	ch <- c.dialerLatencyAvg10
	ch <- c.dialerLatencyMovingAvg
	ch <- c.healthCheckTotal
	ch <- c.healthCheckFailure
	ch <- c.groupAliveDialers
}

func (c *DialerCollector) Collect(ch chan<- prometheus.Metric) {
	cp := c.state.GetControlPlane()
	if cp == nil {
		return
	}
	for _, m := range c.convert(readDialerScrape(cp.OutboundGroups())) {
		ch <- m
	}
}

func readDialerScrape(groups []*outbound.DialerGroup) []groupSample {
	samples := make([]groupSample, 0, len(groups))
	for _, group := range groups {
		if group == nil {
			continue
		}
		sample := groupSample{name: group.Name, alive: map[string]int{}}
		for _, d := range group.Dialers {
			if d == nil || d.Property() == nil {
				continue
			}
			sample.nodes = append(sample.nodes, readNodeSample(d))
		}
		for _, typ := range dialerMetricNetworkTypes {
			if set := group.MustGetAliveDialerSet(typ); set != nil {
				sample.alive[typ.String()] = set.Len()
			}
		}
		samples = append(samples, sample)
	}
	return samples
}

func readNodeSample(d *dialer.Dialer) nodeSample {
	node := nodeSample{name: d.Property().Name}
	for _, typ := range dialerMetricNetworkTypes {
		n := networkSample{network: typ.String()}
		n.alive, n.last, n.avg10, n.movingAvg, n.hasLast = d.GetCollectionState(typ)
		n.checks, n.failures = d.GetCollectionCounters(typ)
		node.networks = append(node.networks, n)
	}
	return node
}

func (c *DialerCollector) convert(groups []groupSample) []prometheus.Metric {
	var metrics []prometheus.Metric
	for _, g := range groups {
		group := labelValue(g.name)
		seen := make(map[string]int, len(g.nodes))
		for _, node := range g.nodes {
			// Make the name valid first: two names can become equal.
			name := dialerMetricName(seen, labelValue(node.name))
			for _, n := range node.networks {
				metrics = c.appendNetwork(metrics, n, group, name, n.network)
			}
		}
		for network, alive := range g.alive {
			metrics = append(metrics, prometheus.MustNewConstMetric(
				c.groupAliveDialers, prometheus.GaugeValue, float64(alive), group, network))
		}
	}
	return metrics
}

func (c *DialerCollector) appendNetwork(metrics []prometheus.Metric, n networkSample, labels ...string) []prometheus.Metric {
	add := func(d *prometheus.Desc, t prometheus.ValueType, v float64) {
		metrics = append(metrics, prometheus.MustNewConstMetric(d, t, v, labels...))
	}
	alive := 0.0
	if n.alive {
		alive = 1
	}
	add(c.dialerAlive, prometheus.GaugeValue, alive)
	if n.hasLast {
		add(c.dialerLatencyLast, prometheus.GaugeValue, n.last.Seconds())
	}
	add(c.dialerLatencyAvg10, prometheus.GaugeValue, n.avg10.Seconds())
	add(c.dialerLatencyMovingAvg, prometheus.GaugeValue, n.movingAvg.Seconds())
	add(c.healthCheckTotal, prometheus.CounterValue, float64(n.checks))
	add(c.healthCheckFailure, prometheus.CounterValue, float64(n.failures))
	return metrics
}
