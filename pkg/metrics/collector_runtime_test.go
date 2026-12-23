/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metrics

import (
	"strings"
	"testing"

	"github.com/daeuniverse/dae/control"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// snapshotCollector feeds a fixed snapshot through the conversion of RuntimeCollector.
type snapshotCollector struct {
	*RuntimeCollector
	snapshot control.RuntimeStatsSnapshot
}

func (c snapshotCollector) Collect(ch chan<- prometheus.Metric) {
	for _, m := range c.convert(c.snapshot) {
		ch <- m
	}
}

func TestRuntimeSnapshotConversion(t *testing.T) {
	collector := snapshotCollector{
		RuntimeCollector: NewRuntimeCollector(nil),
		snapshot: control.RuntimeStatsSnapshot{
			UploadTotal:   11,
			DownloadTotal: 22,
			UploadRate:    33,
			DownloadRate:  44,
		},
	}
	const want = `
# HELP dae_runtime_download_bytes_total Total downloaded bytes observed by runtime traffic statistics
# TYPE dae_runtime_download_bytes_total counter
dae_runtime_download_bytes_total 22
# HELP dae_runtime_download_rate_bytes_per_second Current download throughput observed by runtime traffic statistics
# TYPE dae_runtime_download_rate_bytes_per_second gauge
dae_runtime_download_rate_bytes_per_second 44
# HELP dae_runtime_upload_bytes_total Total uploaded bytes observed by runtime traffic statistics
# TYPE dae_runtime_upload_bytes_total counter
dae_runtime_upload_bytes_total 11
# HELP dae_runtime_upload_rate_bytes_per_second Current upload throughput observed by runtime traffic statistics
# TYPE dae_runtime_upload_rate_bytes_per_second gauge
dae_runtime_upload_rate_bytes_per_second 33
`
	if err := testutil.CollectAndCompare(collector, strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}
