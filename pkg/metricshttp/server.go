/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

// Package metricshttp serves the Prometheus metrics endpoint.
package metricshttp

import (
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type EndpointConfig struct {
	ListenAddress  string
	Username       string
	Password       string
	TlsCertificate string
	TlsKey         string
	PrometheusPath string
}

func NormalizePrometheusPath(path string) string {
	if path == "" {
		return "/metrics"
	}
	if !strings.HasPrefix(path, "/") {
		return "/" + path
	}
	return path
}

func NewEndpointServer(cfg EndpointConfig, registry *prometheus.Registry, errorLog promhttp.Logger) *http.Server {
	metrics := BasicAuthMiddleware(
		// ContinueOnError: one collector's error must not blank the whole scrape.
		// Each scrape scans the connection tables, so only two run at a time.
		promhttp.HandlerFor(registry, promhttp.HandlerOpts{ErrorLog: errorLog, ErrorHandling: promhttp.ContinueOnError, MaxRequestsInFlight: 2}),
		cfg.Username, cfg.Password,
	)
	// No ServeMux: it panics on a configured path with a space or a brace.
	path := NormalizePrometheusPath(cfg.PrometheusPath)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		metrics.ServeHTTP(w, r)
	})
	return &http.Server{
		Addr:              cfg.ListenAddress,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// Listen binds before it returns, so a bind failure reaches the caller. It
// loads the key pair first, so that a bad pair never opens the port.
func Listen(cfg EndpointConfig) (net.Listener, error) {
	if cfg.TlsCertificate == "" {
		return net.Listen("tcp", cfg.ListenAddress)
	}
	cert, err := tls.LoadX509KeyPair(cfg.TlsCertificate, cfg.TlsKey)
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", cfg.ListenAddress)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}), nil
}
