/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package metricshttp

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func basicAuthValue(user, pass string) string {
	token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return "Basic " + token
}

func TestNormalizePrometheusPath(t *testing.T) {
	if got := NormalizePrometheusPath(""); got != "/metrics" {
		t.Fatalf("unexpected default path: got=%q want=%q", got, "/metrics")
	}
	if got := NormalizePrometheusPath("custom"); got != "/custom" {
		t.Fatalf("unexpected relative path normalization: got=%q want=%q", got, "/custom")
	}
	if got := NormalizePrometheusPath("/custom"); got != "/custom" {
		t.Fatalf("unexpected absolute path normalization: got=%q want=%q", got, "/custom")
	}
}

func TestBasicAuthMiddlewareRejectsMissingCredentials(t *testing.T) {
	handler := BasicAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), "dae", "secret")

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unexpected status without credentials: got=%d want=%d", rec.Code, http.StatusUnauthorized)
	}
}

func TestBasicAuthMiddlewareAllowsValidCredentials(t *testing.T) {
	handler := BasicAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), "dae", "secret")

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", basicAuthValue("dae", "secret"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("unexpected status with valid credentials: got=%d want=%d", rec.Code, http.StatusNoContent)
	}
}

func TestBasicAuthMiddlewareRejectsWrongCredentials(t *testing.T) {
	handler := BasicAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), "dae", "secret")
	for name, value := range map[string]string{
		"wrong user name": basicAuthValue("other", "secret"),
		"wrong password":  basicAuthValue("dae", "other"),
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			req.Header.Set("Authorization", value)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status: got=%d want=401", rec.Code)
			}
		})
	}
}

// Without these limits a client that does not read the response holds a scrape slot.
func TestEndpointServerTimeouts(t *testing.T) {
	server := NewEndpointServer(EndpointConfig{ListenAddress: "127.0.0.1:0"}, prometheus.NewRegistry(), nil)
	for _, tc := range []struct {
		name      string
		got, want time.Duration
	}{
		{"ReadHeaderTimeout", server.ReadHeaderTimeout, 5 * time.Second},
		{"ReadTimeout", server.ReadTimeout, 10 * time.Second},
		{"WriteTimeout", server.WriteTimeout, 30 * time.Second},
		{"IdleTimeout", server.IdleTimeout, 60 * time.Second},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: got=%v want=%v", tc.name, tc.got, tc.want)
		}
	}
}

// blockingCollector holds each scrape inside Collect until release is closed.
type blockingCollector struct {
	desc    *prometheus.Desc
	entered chan struct{}
	release chan struct{}
}

func (c blockingCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }
func (c blockingCollector) Collect(ch chan<- prometheus.Metric) {
	c.entered <- struct{}{}
	<-c.release
	ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, 1)
}

func TestMetricsHandlerLimitsConcurrentScrapes(t *testing.T) {
	c := blockingCollector{
		desc:    prometheus.NewDesc("dae_test_block", "block", nil, nil),
		entered: make(chan struct{}, 4),
		release: make(chan struct{}),
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	handler := NewEndpointServer(EndpointConfig{}, reg, nil).Handler
	scrape := func() int {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Code
	}
	codes := make(chan int, 3)
	for range 2 {
		go func() { codes <- scrape() }()
		<-c.entered
	}

	go func() { codes <- scrape() }()
	select {
	case code := <-codes:
		if code != http.StatusServiceUnavailable {
			t.Errorf("third concurrent scrape: status=%d want=503", code)
		}
	case <-c.entered:
		t.Error("third concurrent scrape reached the collector, want 503")
	}
	close(c.release)
	for range 2 {
		if code := <-codes; code != http.StatusOK {
			t.Errorf("blocked scrape: status=%d want=200", code)
		}
	}
	if code := scrape(); code != http.StatusOK {
		t.Errorf("scrape after the others ended: status=%d want=200", code)
	}
}

func TestNewEndpointServerServesPrometheusWithAuth(t *testing.T) {
	reg := prometheus.NewRegistry()
	counter := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "dae_test_metric_total",
		Help: "test metric",
	})
	reg.MustRegister(counter)
	counter.Inc()

	server := NewEndpointServer(EndpointConfig{
		ListenAddress:  "127.0.0.1:0",
		Username:       "dae",
		Password:       "secret",
		PrometheusPath: "/custom-metrics",
	}, reg, nil)

	metricsReq := httptest.NewRequest(http.MethodGet, "/custom-metrics", nil)
	metricsReq.Header.Set("Authorization", basicAuthValue("dae", "secret"))
	metricsRec := httptest.NewRecorder()
	server.Handler.ServeHTTP(metricsRec, metricsReq)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("unexpected metrics status: got=%d want=%d", metricsRec.Code, http.StatusOK)
	}
	if body := metricsRec.Body.String(); !strings.Contains(body, "dae_test_metric_total") {
		t.Fatalf("expected Prometheus response body to contain test metric, got=%q", body)
	}
}

// ServeMux panics on some of these paths, and r.URL.Path arrives percent-decoded.
func TestEndpointHandlerServesUnusualPath(t *testing.T) {
	for _, tc := range []struct{ path, request string }{
		{"/dae metrics", "/dae%20metrics"},
		{"/metrics/{x", "/metrics/%7Bx"},
	} {
		handler := NewEndpointServer(EndpointConfig{PrometheusPath: tc.path}, prometheus.NewRegistry(), nil).Handler
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.request, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("path %q: status=%d want=200", tc.path, rec.Code)
		}
	}
}

// dupCollector emits the same label set twice, as two same-named nodes in one
// group would.
type dupCollector struct{ desc *prometheus.Desc }

func (c dupCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }
func (c dupCollector) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, 1, "dup")
	ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, 0, "dup")
}

func TestPrometheusHandlerSurvivesCollectorError(t *testing.T) {
	reg := prometheus.NewRegistry()
	counter := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "dae_test_metric_total",
		Help: "test metric",
	})
	reg.MustRegister(counter, dupCollector{prometheus.NewDesc("dae_test_dup", "dup", []string{"name"}, nil)})

	var logged logRecorder
	server := NewEndpointServer(EndpointConfig{
		ListenAddress: "127.0.0.1:0",
	}, reg, &logged)
	rec := httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("one bad collector must not fail the scrape: status=%d body=%q", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); !strings.Contains(body, "dae_test_metric_total") {
		t.Fatalf("healthy metrics missing from body: %q", body)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "dae_test_dup") {
		t.Errorf("want one log call that names dae_test_dup, got %q", []string(logged))
	}
}

type logRecorder []string

func (l *logRecorder) Println(v ...any) { *l = append(*l, fmt.Sprintln(v...)) }
