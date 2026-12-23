/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/daeuniverse/dae/component/nativeapi"
)

const (
	endpointOffGlobal = "global {\n  log_level: info\n}\n"
	endpointOnGlobal  = "global {\n  log_level: info\n  endpoint_listen_address: '127.0.0.1:5556'\n}\n"
)

// newEndpointFlowEditor starts an editor whose global module is startGlobal.
func newEndpointFlowEditor(t *testing.T, startGlobal string) (*configEditor, *fakeConfigOperations, configSourceFile) {
	t.Helper()
	main, _ := newManagedTree(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(main), flowGlobalRel), []byte(startGlobal), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := &fakeConfigOperations{}
	e := newFlowEditor(t, main, true, ops)
	conf, err := e.buildCandidate(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.globalAtStart = conf.Global
	return e, ops, flowSource(t, e, flowGlobalRel)
}

func replaceSource(e *configEditor, target configSourceFile, content string) error {
	_, err := e.ReplaceConfigSource(context.Background(), nativeapi.ReplaceConfigSourceRequest{
		SourceID: target.id,
		IfMatch:  rawSHA256(target.raw),
		Content:  content,
	})
	return err
}

func requireEndpointRefusal(t *testing.T, err error, ops *fakeConfigOperations, target configSourceFile) {
	t.Helper()
	apiErr := flowAPIError(t, err)
	const want = "endpoint settings cannot be changed through the config API; edit the file and restart dae"
	if apiErr.Status != 403 || apiErr.Code != "permission_denied" || apiErr.Message != want {
		t.Errorf("got %d %s %q", apiErr.Status, apiErr.Code, apiErr.Message)
	}
	if got, err := os.ReadFile(target.abs); err != nil || string(got) != string(target.raw) {
		t.Errorf("the file changed: %q, %v", got, err)
	}
	if ops.calls != 0 {
		t.Errorf("a reload was queued")
	}
}

func TestConfigReplaceRefusesEndpointChange(t *testing.T) {
	for name, tc := range map[string]struct{ start, next string }{
		"changed value": {endpointOnGlobal, "global {\n  log_level: info\n  endpoint_listen_address: '127.0.0.1:5557'\n}\n"},
		"turned on":     {endpointOffGlobal, endpointOnGlobal},
	} {
		t.Run(name, func(t *testing.T) {
			e, ops, target := newEndpointFlowEditor(t, tc.start)
			requireEndpointRefusal(t, replaceSource(e, target, tc.next), ops, target)
		})
	}
}

func TestConfigReplaceAcceptsOtherChangeWithCredentials(t *testing.T) {
	const start = "global {\n  log_level: info\n  endpoint_listen_address: '127.0.0.1:5556'\n" +
		"  endpoint_username: 'dae'\n  endpoint_password_file: '/etc/dae/password'\n}\n"
	e, ops, target := newEndpointFlowEditor(t, start)
	next := strings.Replace(start, "log_level: info", "log_level: debug", 1)
	if err := replaceSource(e, target, next); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(target.abs); err != nil || string(got) != next {
		t.Errorf("file = %q, %v", got, err)
	}
	if ops.calls != 1 {
		t.Errorf("reload calls = %d, want 1", ops.calls)
	}
}

func TestNodeWritePathRefusesEndpointChange(t *testing.T) {
	e, ops, target := newEndpointFlowEditor(t, endpointOffGlobal)
	_, err := e.commitSourceUpdate(context.Background(), target, []byte(endpointOnGlobal),
		nativeapi.OperationKindReload, "", "", nil)
	requireEndpointRefusal(t, err, ops, target)
}

// getBoth returns the source at rel from GetConfig and from GetConfigSource.
func getBoth(t *testing.T, e *configEditor, rel string) (redacted bool, listed, single nativeapi.ConfigSourceContent, complete bool) {
	t.Helper()
	target := flowSource(t, e, rel)
	result, err := e.GetConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range result.Sources {
		if s.ID == target.id {
			listed = s.ConfigSourceContent
		}
	}
	single, complete, err = e.GetConfigSource(context.Background(), target.id)
	if err != nil {
		t.Fatal(err)
	}
	return result.SecretsRedacted, listed, single, complete
}

func TestGetConfigReturnsEndpointSourceComplete(t *testing.T) {
	const valid = "global {\n  endpoint_listen_address: '127.0.0.1:5556'\n" +
		"  endpoint_username: 'dae'\n  endpoint_password_file: '/etc/dae/password'\n}\n"
	for name, content := range map[string]string{
		"valid":   valid,
		"invalid": valid + "old-api {}\n",
	} {
		t.Run(name, func(t *testing.T) {
			e, _, _ := newEndpointFlowEditor(t, valid)
			if err := os.WriteFile(filepath.Join(e.baseDir, flowGlobalRel), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			redacted, listed, single, complete := getBoth(t, e, flowGlobalRel)
			if redacted || !complete || listed.Content != content || single.Content != content {
				t.Errorf("redacted = %v, complete = %v, content = %q, %q", redacted, complete, listed.Content, single.Content)
			}
		})
	}
}
