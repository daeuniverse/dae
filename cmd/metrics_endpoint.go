/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/pkg/metrics"
	"github.com/daeuniverse/dae/pkg/metricshttp"
	"github.com/sirupsen/logrus"
)

func endpointConfig(g *config.Global) metricshttp.EndpointConfig {
	return metricshttp.EndpointConfig{
		ListenAddress:  g.EndpointListenAddress,
		Username:       g.EndpointUsername,
		TlsCertificate: g.EndpointTlsCertificate,
		TlsKey:         g.EndpointTlsKey,
		PrometheusPath: g.EndpointPrometheusPath,
	}
}

// startMetricsEndpoint returns nil when the endpoint is off or cannot start. It
// never stops dae, because a monitoring port must not keep the proxy down.
func startMetricsEndpoint(g *config.Global, supervisor *runtimeSupervisor, log *logrus.Logger) *http.Server {
	cfg := endpointConfig(g)
	if cfg.ListenAddress == "" {
		return nil
	}
	password, err := readEndpointPasswordFile(g)
	cfg.Password = password
	var listener net.Listener
	if err == nil {
		listener, err = listenMetricsEndpoint(cfg)
	}
	if err != nil {
		log.WithError(err).Errorln("Failed to start the metrics endpoint")
		return nil
	}
	state := metrics.NewState(activeControlPlane(supervisor))
	server := metricshttp.NewEndpointServer(cfg, metrics.NewRegistry(state), endpointErrorLog{log})
	server.Addr = listener.Addr().String()
	warnExposedEndpoint(cfg, log)
	log.Infof("Metrics endpoint listening on %s", server.Addr)
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.WithError(err).Errorln("Metrics endpoint stopped")
		}
	}()
	return server
}

// activeControlPlane reads the supervisor on each call, so that a scrape follows
// reload and shutdown.
func activeControlPlane(supervisor *runtimeSupervisor) func() *control.ControlPlane {
	return func() *control.ControlPlane {
		if active := supervisor.activeSnapshot(); active != nil {
			return active.controlPlane
		}
		return nil
	}
}

// listenMetricsEndpoint binds only when the settings are safe to serve.
func listenMetricsEndpoint(cfg metricshttp.EndpointConfig) (net.Listener, error) {
	// Basic auth cuts the credentials at the first colon.
	if strings.Contains(cfg.Username, ":") {
		return nil, errors.New("endpoint_username must not contain ':'")
	}
	if _, err := loopbackListenAddress(cfg.ListenAddress); err != nil {
		return nil, err
	}
	if err := validateEndpointTLSFiles(cfg); err != nil {
		return nil, err
	}
	return metricshttp.Listen(cfg)
}

// readEndpointPasswordFile keeps the password out of the configuration text,
// which the native API returns and error messages quote.
func readEndpointPasswordFile(g *config.Global) (string, error) {
	path := g.EndpointPasswordFile
	if (g.EndpointUsername == "") != (path == "") {
		return "", errors.New("endpoint_username and endpoint_password_file must be set together")
	}
	if path == "" {
		return "", nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("invalid endpoint_password_file: %w", err)
	}
	if err = common.ValidateFilePermissionForbidden(path, info, 0o077); err != nil {
		return "", fmt.Errorf("invalid endpoint_password_file: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("invalid endpoint_password_file: %w", err)
	}
	password := strings.TrimSpace(string(raw))
	if password == "" {
		return "", fmt.Errorf("invalid endpoint_password_file: %v is empty", path)
	}
	return password, nil
}

func validateEndpointTLSFiles(cfg metricshttp.EndpointConfig) error {
	if cfg.TlsCertificate == "" && cfg.TlsKey == "" {
		return nil
	}
	if cfg.TlsCertificate == "" || cfg.TlsKey == "" {
		return errors.New("endpoint_tls_certificate and endpoint_tls_key must be set together")
	}
	for _, file := range []struct {
		key, path string
		forbidden os.FileMode
	}{
		// The certificate is public: reject only group or other write access.
		{"endpoint_tls_certificate", cfg.TlsCertificate, 0o022},
		{"endpoint_tls_key", cfg.TlsKey, 0o077},
	} {
		info, err := os.Stat(file.path)
		if err != nil {
			return fmt.Errorf("invalid %s: %w", file.key, err)
		}
		if err = common.ValidateFilePermissionForbidden(file.path, info, file.forbidden); err != nil {
			return fmt.Errorf("invalid %s: %w", file.key, err)
		}
	}
	return nil
}

// loopbackListenAddress accepts no host name other than localhost, because a
// DNS lookup can block the start before dae handles signals.
func loopbackListenAddress(address string) (bool, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false, err
	}
	if host == "" {
		return false, nil
	}
	if strings.EqualFold(host, "localhost") {
		return true, nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false, errors.New("the host of endpoint_listen_address must be an IP address, localhost or empty")
	}
	return ip.IsLoopback(), nil
}

func warnExposedEndpoint(cfg metricshttp.EndpointConfig, log *logrus.Logger) {
	if loopback, err := loopbackListenAddress(cfg.ListenAddress); err == nil && loopback {
		return
	}
	var missing []string
	if cfg.Username == "" {
		missing = append(missing, "authentication")
	}
	if cfg.TlsCertificate == "" {
		missing = append(missing, "TLS")
	}
	if len(missing) > 0 {
		log.Warnf("Metrics endpoint listens on a non-loopback address without %s", strings.Join(missing, " and "))
	}
}

// endpointErrorLog raises the scrape errors of promhttp from Info to Error.
type endpointErrorLog struct{ *logrus.Logger }

func (l endpointErrorLog) Println(v ...any) { l.Errorln(v...) }

// endpointSettingsChanged reports a change that needs a restart. Changes are
// free while neither configuration enables the endpoint.
func endpointSettingsChanged(old, next *config.Global) bool {
	if old.EndpointListenAddress == "" && next.EndpointListenAddress == "" {
		return false
	}
	return endpointConfig(old) != endpointConfig(next) || old.EndpointPasswordFile != next.EndpointPasswordFile
}
