/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026, daeuniverse Organization <dae@v2raya.org>
 */

package control

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

type daensSysctlWrite struct {
	name  string
	value string
	watch bool
}

func recordDaensSysctlWrites(writes *[]daensSysctlWrite) daensSysctlWriter {
	return func(name, value string, watch bool) error {
		*writes = append(*writes, daensSysctlWrite{name: name, value: value, watch: watch})
		return nil
	}
}

// TestApplyDaensSysctlsWritesDaeNsValues pins the whole set of writes dae makes
// inside daens. rp_filter is the regression this file exists for: the kernel
// evaluates it as max(conf.all, conf.<iface>), dae0peer inherits UFW's
// net.ipv4.conf.default.rp_filter=1, and a strict dae0peer silently drops
// redirected packets before tproxy can receive them. Setting only one of the
// two nodes is inert.
func TestApplyDaensSysctlsWritesDaeNsValues(t *testing.T) {
	var writes []daensSysctlWrite
	if err := applyDaensSysctls(recordDaensSysctlWrites(&writes)); err != nil {
		t.Fatalf("applyDaensSysctls() error = %v", err)
	}

	want := []daensSysctlWrite{
		{name: "net.ipv4.tcp_early_demux", value: "1", watch: false},
		{name: "net.ipv4.ip_early_demux", value: "1", watch: false},
		{name: "net.ipv4.conf.dae0peer.rp_filter", value: "0", watch: false},
		{name: "net.ipv4.conf.all.rp_filter", value: "0", watch: false},
		{name: "net.ipv4.conf.dae0peer.accept_local", value: "1", watch: false},
	}
	if len(writes) != len(want) {
		t.Fatalf("applyDaensSysctls() made %d writes, want %d: %v", len(writes), len(want), writes)
	}
	for _, w := range want {
		if !slices.Contains(writes, w) {
			t.Errorf("applyDaensSysctls() did not write %s=%s (watch=%v); got %v", w.name, w.value, w.watch, writes)
		}
	}
}

// TestApplyDaensSysctlsNeverWatchesDaensKeys guards the watcher boundary. The
// watcher goroutine runs in the host netns, so a daens key registered with
// watch=true would be read and rewritten through the host view. It would also
// make net.ipv4.conf.all.rp_filter collide with the host-side expectation.
func TestApplyDaensSysctlsNeverWatchesDaensKeys(t *testing.T) {
	var writes []daensSysctlWrite
	if err := applyDaensSysctls(recordDaensSysctlWrites(&writes)); err != nil {
		t.Fatalf("applyDaensSysctls() error = %v", err)
	}
	for _, w := range writes {
		if w.watch {
			t.Errorf("daens sysctl %s was registered with the host watcher", w.name)
		}
	}
}

// TestApplyDaensSysctlsWrapsWriteFailure keeps the outer error informative and
// wrapped: cmd/run.go prints the whole chain, while netns_inner_error_level_test.go
// relies on inner sites wrapping their cause with %w.
func TestApplyDaensSysctlsWrapsWriteFailure(t *testing.T) {
	writeErr := errors.New("write failed")
	for _, tc := range []struct {
		name string
		want string
	}{
		{name: "net.ipv4.conf.dae0peer.rp_filter", want: "failed to set rp_filter for dae0peer"},
		{name: "net.ipv4.conf.all.rp_filter", want: "failed to set rp_filter for all in daens"},
		{name: "net.ipv4.conf.dae0peer.accept_local", want: "failed to set accept_local for dae0peer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := applyDaensSysctls(func(name, value string, watch bool) error {
				if name == tc.name {
					return writeErr
				}
				return nil
			})
			if !errors.Is(err, writeErr) {
				t.Fatalf("applyDaensSysctls() error = %v, want it to wrap %v", err, writeErr)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("applyDaensSysctls() error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestSetupSysctlAppliesDaensSysctls is the wiring guard for the unit tests
// above: they cover applyDaensSysctls itself, this pins that setupSysctl calls
// it after switching into daens.
func TestSetupSysctlAppliesDaensSysctls(t *testing.T) {
	src := readPackageSource(t, "netns_utils.go")

	start := strings.Index(src, "func (ns *DaeNetns) setupSysctl()")
	if start < 0 {
		t.Fatal("setupSysctl is gone")
	}
	rest := src[start:]
	end := strings.Index(rest, "\nfunc ")
	if end < 0 {
		end = len(rest)
	}
	body := rest[:end]

	switchIdx := strings.Index(body, "netns.Set(ns.daeNs)")
	applyIdx := strings.Index(body, "applyDaensSysctls(writeDaensSysctl)")
	if switchIdx < 0 {
		t.Fatal("setupSysctl no longer switches into daens")
	}
	if applyIdx < 0 || applyIdx < switchIdx {
		t.Fatal("setupSysctl must apply the daens sysctls after switching into daens")
	}
}
