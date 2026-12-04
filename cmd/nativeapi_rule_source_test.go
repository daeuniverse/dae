/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/daeuniverse/dae/component/nativeapi"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
)

func readRuleSources(t *testing.T, files map[string]string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, _, err := readConfig(filepath.Join(dir, "config.dae"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func assertRuleSource(t *testing.T, got *nativeapi.RuleSource, file string, line, column uint64) {
	t.Helper()
	if got == nil || got.File != file || got.SourceID != sourceIDFor(file) || got.Line != line || got.Column == nil || *got.Column != column {
		t.Fatalf("source = %+v, want %s (%s) at %d:%d", got, file, sourceIDFor(file), line, column)
	}
}

func TestNativeRoutingRuleSources(t *testing.T) {
	cfg := readRuleSources(t, map[string]string{
		"config.dae": `global {}
include { 'config.d/*.dae' }
routing {
  domain(example.org) -> direct
  fallback: direct
}`,
		"config.d/routing.dae": `routing {
    domain(example.org) -> direct

    fallback: block
}`,
	})
	p := &nativeAPIProvider{}
	list := p.nativeRoutingRules(control.RoutingRulesSnapshot{
		Rules:          []control.RoutingRuleSnapshot{{Source: cfg.Routing.Rules[0].Source}, {Source: cfg.Routing.Rules[1].Source}},
		FallbackSource: cfg.Routing.FallbackSource,
	})
	if len(list.Rules) != 3 {
		t.Fatalf("got %d routing entries, want 3", len(list.Rules))
	}
	assertRuleSource(t, list.Rules[0].Source, "config.dae", 4, 3)
	assertRuleSource(t, list.Rules[1].Source, "config.d/routing.dae", 2, 5)
	assertRuleSource(t, list.Rules[2].Source, "config.d/routing.dae", 4, 5)
	assertRuleSource(t, list.Fallback.Source, "config.d/routing.dae", 4, 5)
}
