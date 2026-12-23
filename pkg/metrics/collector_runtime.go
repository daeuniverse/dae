/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import (
	"github.com/daeuniverse/dae/control"
	"github.com/prometheus/client_golang/prometheus"
)

type RuntimeCollector struct {
	state *State

	uploadBytesTotal           *prometheus.Desc
	downloadBytesTotal         *prometheus.Desc
	uploadRateBytesPerSecond   *prometheus.Desc
	downloadRateBytesPerSecond *prometheus.Desc
}

func NewRuntimeCollector(state *State) *RuntimeCollector {
	return &RuntimeCollector{
		state: state,
		uploadBytesTotal: prometheus.NewDesc(
			"dae_runtime_upload_bytes_total",
			"Total uploaded bytes observed by runtime traffic statistics",
			nil,
			nil,
		),
		downloadBytesTotal: prometheus.NewDesc(
			"dae_runtime_download_bytes_total",
			"Total downloaded bytes observed by runtime traffic statistics",
			nil,
			nil,
		),
		uploadRateBytesPerSecond: prometheus.NewDesc(
			"dae_runtime_upload_rate_bytes_per_second",
			"Current upload throughput observed by runtime traffic statistics",
			nil,
			nil,
		),
		downloadRateBytesPerSecond: prometheus.NewDesc(
			"dae_runtime_download_rate_bytes_per_second",
			"Current download throughput observed by runtime traffic statistics",
			nil,
			nil,
		),
	}
}

func (c *RuntimeCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.uploadBytesTotal
	ch <- c.downloadBytesTotal
	ch <- c.uploadRateBytesPerSecond
	ch <- c.downloadRateBytesPerSecond
}

func (c *RuntimeCollector) Collect(ch chan<- prometheus.Metric) {
	cp := c.state.GetControlPlane()
	if cp == nil {
		return
	}
	// Zero selects 30 minutes of history, which the collector drops.
	for _, m := range c.convert(cp.SnapshotRuntimeStats(1, 1)) {
		ch <- m
	}
}

func (c *RuntimeCollector) convert(s control.RuntimeStatsSnapshot) []prometheus.Metric {
	return []prometheus.Metric{
		prometheus.MustNewConstMetric(c.uploadBytesTotal, prometheus.CounterValue, float64(s.UploadTotal)),
		prometheus.MustNewConstMetric(c.downloadBytesTotal, prometheus.CounterValue, float64(s.DownloadTotal)),
		prometheus.MustNewConstMetric(c.uploadRateBytesPerSecond, prometheus.GaugeValue, float64(s.UploadRate)),
		prometheus.MustNewConstMetric(c.downloadRateBytesPerSecond, prometheus.GaugeValue, float64(s.DownloadRate)),
	}
}
