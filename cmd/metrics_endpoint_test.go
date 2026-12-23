/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/daeuniverse/dae/config"
	"github.com/daeuniverse/dae/control"
	"github.com/daeuniverse/dae/pkg/config_parser"
	"github.com/daeuniverse/dae/pkg/metrics"
	"github.com/daeuniverse/dae/pkg/metricshttp"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// writeTestCert writes a self-signed certificate for 127.0.0.1 and returns its
// paths and a pool that trusts it.
func writeTestCert(t *testing.T) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for path, data := range map[string][]byte{
		certPath: certPEM,
		keyPath:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath, pool
}

func chmodTestFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// writePasswordFile writes content with mode, independent of the umask.
func writePasswordFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	chmodTestFile(t, path, mode)
	return path
}

// requireOneError checks that the endpoint did not start and said why once.
func requireOneError(t *testing.T, server *http.Server, hook *logtest.Hook) {
	t.Helper()
	if server != nil {
		_ = server.Close()
		t.Fatal("endpoint started, want nil")
	}
	entries := hook.AllEntries()
	if len(entries) != 1 || entries[0].Level != logrus.ErrorLevel {
		t.Fatalf("want exactly one Error entry, got %d", len(entries))
	}
}

func TestStartMetricsEndpointDisabled(t *testing.T) {
	log, hook := logtest.NewNullLogger()
	g := &config.Global{EndpointUsername: "dae", EndpointPasswordFile: filepath.Join(t.TempDir(), "missing")}
	server := startMetricsEndpoint(g, newRuntimeSupervisor(nil), log)
	if server != nil {
		_ = server.Close()
		t.Fatalf("endpoint started on %s without a listen address", server.Addr)
	}
	if n := len(hook.AllEntries()); n != 0 {
		t.Fatalf("a disabled endpoint logged %d entries", n)
	}
}

func TestStartMetricsEndpointInvalidConfigFailsClosed(t *testing.T) {
	cert, key, _ := writeTestCert(t)
	openCert, openKey, _ := writeTestCert(t)
	chmodTestFile(t, openCert, 0o664)
	chmodTestFile(t, openKey, 0o640)
	worldCert, _, _ := writeTestCert(t)
	chmodTestFile(t, worldCert, 0o666)
	corrupt := filepath.Join(t.TempDir(), "corrupt.pem")
	if err := os.WriteFile(corrupt, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(t.TempDir(), "fifo.pem")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	password := writePasswordFile(t, "s3cret-value\n", 0o600)
	passwordDir := t.TempDir()
	chmodTestFile(t, passwordDir, 0o700)
	withPasswordFile := func(path string) config.Global {
		return config.Global{EndpointUsername: "dae", EndpointPasswordFile: path}
	}
	for _, tc := range []struct {
		name string
		g    config.Global
	}{
		{"username only", config.Global{EndpointUsername: "dae"}},
		{"password file only", config.Global{EndpointPasswordFile: password}},
		{"password file missing", withPasswordFile(password + ".none")},
		{"password file is a directory", withPasswordFile(passwordDir)},
		{"password file is a FIFO", withPasswordFile(fifo)},
		{"password file readable by group", withPasswordFile(writePasswordFile(t, "s3cret-value", 0o640))},
		{"password file readable by others", withPasswordFile(writePasswordFile(t, "s3cret-value", 0o604))},
		{"password file executable by group", withPasswordFile(writePasswordFile(t, "s3cret-value", 0o610))},
		{"password file empty", withPasswordFile(writePasswordFile(t, "", 0o600))},
		{"password file white space only", withPasswordFile(writePasswordFile(t, " \t\r\n", 0o600))},
		{"certificate only", config.Global{EndpointTlsCertificate: cert}},
		{"key only", config.Global{EndpointTlsKey: key}},
		{"key mode too open", config.Global{EndpointTlsCertificate: cert, EndpointTlsKey: openKey}},
		{"certificate writable by group", config.Global{EndpointTlsCertificate: openCert, EndpointTlsKey: key}},
		{"certificate writable by others", config.Global{EndpointTlsCertificate: worldCert, EndpointTlsKey: key}},
		{"corrupt certificate", config.Global{EndpointTlsCertificate: corrupt, EndpointTlsKey: key}},
		{"certificate missing", config.Global{EndpointTlsCertificate: cert + ".none", EndpointTlsKey: key}},
		{"key is a directory", config.Global{EndpointTlsCertificate: cert, EndpointTlsKey: t.TempDir()}},
		{"key is a FIFO", config.Global{EndpointTlsCertificate: cert, EndpointTlsKey: fifo}},
		{"username with a colon", config.Global{EndpointUsername: "da:e", EndpointPasswordFile: password}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := freeTCPAddr(t)
			g := tc.g
			g.EndpointListenAddress = addr
			log, hook := logtest.NewNullLogger()
			started := make(chan *http.Server, 1)
			go func() { started <- startMetricsEndpoint(&g, newRuntimeSupervisor(nil), log) }()
			select {
			case server := <-started:
				requireOneError(t, server, hook)
			case <-time.After(10 * time.Second):
				t.Fatal("the start blocks")
			}
			// Stage check: a password row must not pass for a different reason.
			if tc.g.EndpointUsername != "da:e" && (tc.g.EndpointUsername != "" || tc.g.EndpointPasswordFile != "") {
				got := fmt.Sprint(hook.LastEntry().Data[logrus.ErrorKey])
				if !strings.Contains(got, "endpoint_password_file") {
					t.Errorf("error %q does not name endpoint_password_file", got)
				}
			}
			if tc.g.EndpointUsername == "da:e" {
				got := fmt.Sprint(hook.LastEntry().Data[logrus.ErrorKey])
				if want := "endpoint_username must not contain ':'"; got != want {
					t.Errorf("error: got=%q want=%q", got, want)
				}
			}
			if line, err := hook.LastEntry().String(); err != nil || strings.Contains(line, "s3cret-value") {
				t.Errorf("password in the log or unreadable entry: %v", err)
			}
			l, err := net.Listen("tcp", addr)
			if err != nil {
				t.Fatalf("something still listens on %s: %v", addr, err)
			}
			_ = l.Close()
		})
	}
}

func TestStartMetricsEndpointPortInUse(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	for name, addr := range map[string]string{
		"port in use":            busy.Addr().String(),
		"address does not parse": "not an address",
	} {
		t.Run(name, func(t *testing.T) {
			log, hook := logtest.NewNullLogger()
			g := &config.Global{EndpointListenAddress: addr}
			requireOneError(t, startMetricsEndpoint(g, newRuntimeSupervisor(nil), log), hook)
		})
	}
}

func TestStartMetricsEndpointWarnsOnExposedListener(t *testing.T) {
	cert, key, _ := writeTestCert(t)
	auth := config.Global{EndpointUsername: "dae", EndpointPasswordFile: writePasswordFile(t, "s3cret-value", 0o600)}
	for _, tc := range []struct {
		name      string
		listen    string
		g         config.Global
		tls       bool
		wantNamed []string
	}{
		{name: "loopback IPv4", listen: "127.0.0.1:0"},
		{name: "loopback IPv6 host", listen: "[::1]:0"},
		{name: "localhost", listen: "localhost:0"},
		{name: "any address without auth and TLS", listen: "0.0.0.0:0", wantNamed: []string{"authentication", "TLS"}},
		{name: "empty host", listen: ":0", wantNamed: []string{"authentication", "TLS"}},
		{name: "any address with auth only", listen: "[::]:0", g: auth, wantNamed: []string{"TLS"}},
		{name: "any address with TLS only", listen: "0.0.0.0:0", tls: true, wantNamed: []string{"authentication"}},
		{name: "any address with auth and TLS", listen: "0.0.0.0:0", g: auth, tls: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.HasPrefix(tc.listen, "[::") {
				l, err := net.Listen("tcp", tc.listen)
				if err != nil {
					t.Skipf("no IPv6 in this environment: %v", err)
				}
				_ = l.Close()
			}
			g := tc.g
			g.EndpointListenAddress = tc.listen
			if tc.tls {
				g.EndpointTlsCertificate, g.EndpointTlsKey = cert, key
			}
			log, hook := logtest.NewNullLogger()
			server := startMetricsEndpoint(&g, newRuntimeSupervisor(nil), log)
			if server == nil {
				t.Fatal("endpoint did not start")
			}
			t.Cleanup(func() { _ = server.Close() })
			requireExposureWarning(t, hook, tc.wantNamed)
		})
	}
}

func TestStartMetricsEndpointRejectsHostName(t *testing.T) {
	log, hook := logtest.NewNullLogger()
	g := &config.Global{EndpointListenAddress: "dae.invalid:0"}
	requireOneError(t, startMetricsEndpoint(g, newRuntimeSupervisor(nil), log), hook)
	got := fmt.Sprint(hook.LastEntry().Data[logrus.ErrorKey])
	if want := "the host of endpoint_listen_address must be an IP address, localhost or empty"; got != want {
		t.Errorf("error: got=%q want=%q", got, want)
	}
}

// The decision needs no bind, so it holds also where lo or IPv6 is missing.
func TestWarnExposedEndpointLoopback(t *testing.T) {
	for _, listen := range []string{"[::1%lo]:5556", "LOCALHOST:5556"} {
		t.Run(listen, func(t *testing.T) {
			log, hook := logtest.NewNullLogger()
			warnExposedEndpoint(metricshttp.EndpointConfig{ListenAddress: listen}, log)
			requireExposureWarning(t, hook, nil)
		})
	}
}

// requireExposureWarning checks for no warning when wantNamed is empty, and
// else for exactly one that names those protections and no other.
func requireExposureWarning(t *testing.T, hook *logtest.Hook, wantNamed []string) {
	t.Helper()
	var warns []string
	for _, entry := range hook.AllEntries() {
		line, err := entry.String()
		if err != nil || strings.Contains(line, "s3cret-value") {
			t.Errorf("password in the log or unreadable entry: %v", err)
		}
		if entry.Level == logrus.WarnLevel {
			warns = append(warns, entry.Message)
		}
	}
	if want := min(len(wantNamed), 1); len(warns) != want {
		t.Fatalf("want %d warning, got %q", want, warns)
	}
	if len(wantNamed) == 0 {
		return
	}
	for _, word := range []string{"authentication", "TLS"} {
		if got, want := strings.Contains(warns[0], word), slices.Contains(wantNamed, word); got != want {
			t.Errorf("warning %q: names %s=%v want=%v", warns[0], word, got, want)
		}
	}
}

func TestEndpointServesTLS(t *testing.T) {
	for _, tc := range []struct {
		name              string
		certMode, keyMode os.FileMode
	}{
		{"certificate 0640 key 0600", 0o640, 0o600},
		{"certificate 0600 key 0400", 0o600, 0o400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, key, pool := writeTestCert(t)
			chmodTestFile(t, cert, tc.certMode)
			chmodTestFile(t, key, tc.keyMode)
			g := &config.Global{EndpointListenAddress: "127.0.0.1:0", EndpointTlsCertificate: cert, EndpointTlsKey: key}
			server := startTestEndpoint(t, g, newRuntimeSupervisor(nil))
			client := testHTTPClient()
			client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
			if code, _ := scrapeEndpoint(t, client, "https://"+server.Addr+"/metrics"); code != http.StatusOK {
				t.Errorf("https: status=%d want=200", code)
			}
			resp, err := testHTTPClient().Get("http://" + server.Addr + "/metrics")
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					t.Error("plain HTTP got 200 from a TLS endpoint")
				}
			}
		})
	}
}

func TestEndpointSettingsChanged(t *testing.T) {
	enabled := config.Global{EndpointListenAddress: "127.0.0.1:5556", EndpointPrometheusPath: "/metrics"}
	off := config.Global{EndpointPrometheusPath: "/metrics"}
	for _, tc := range []struct {
		name   string
		old    config.Global
		change func(*config.Global)
		want   bool
	}{
		{"listen address", enabled, func(g *config.Global) { g.EndpointListenAddress = "127.0.0.1:5557" }, true},
		{"username", enabled, func(g *config.Global) { g.EndpointUsername = "dae" }, true},
		{"password file", enabled, func(g *config.Global) { g.EndpointPasswordFile = "password" }, true},
		{"tls certificate", enabled, func(g *config.Global) { g.EndpointTlsCertificate = "cert.pem" }, true},
		{"tls key", enabled, func(g *config.Global) { g.EndpointTlsKey = "key.pem" }, true},
		{"prometheus path", enabled, func(g *config.Global) { g.EndpointPrometheusPath = "/other" }, true},
		{"turned on", off, func(g *config.Global) { g.EndpointListenAddress = "127.0.0.1:5556" }, true},
		{"turned off", enabled, func(g *config.Global) { g.EndpointListenAddress = "" }, true},
		{"unrelated field", enabled, func(g *config.Global) { g.LogLevel = "debug" }, false},
		{"both off", off, func(g *config.Global) { g.EndpointUsername = "dae" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := tc.old
			tc.change(&next)
			if got := endpointSettingsChanged(&tc.old, &next); got != tc.want {
				t.Fatalf("got=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestEndpointAcceptsPasswordOfFile(t *testing.T) {
	const password = `pa#ss'w"o,rd`
	g := &config.Global{
		EndpointListenAddress: "127.0.0.1:0",
		EndpointUsername:      "dae",
		EndpointPasswordFile:  writePasswordFile(t, " \t"+password+"\r\n", 0o400),
	}
	server := startTestEndpoint(t, g, newRuntimeSupervisor(nil))
	requireStatus := func(given string, want int) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "http://"+server.Addr+"/metrics", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("dae", given)
		resp, err := testHTTPClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("password %q: status=%d want=%d", given, resp.StatusCode, want)
		}
	}
	requireStatus(password, http.StatusOK)
	requireStatus(password+"x", http.StatusUnauthorized)
	requireStatus(password+"\r\n", http.StatusUnauthorized)

	// The endpoint reads the file one time, when it starts.
	const other = "other-password"
	chmodTestFile(t, g.EndpointPasswordFile, 0o600)
	if err := os.WriteFile(g.EndpointPasswordFile, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	chmodTestFile(t, g.EndpointPasswordFile, 0o400)
	requireStatus(password, http.StatusOK)
	requireStatus(other, http.StatusUnauthorized)
}

// startTestEndpoint fails the test when the endpoint does not start.
func startTestEndpoint(t *testing.T, g *config.Global, supervisor *runtimeSupervisor) *http.Server {
	t.Helper()
	log, hook := logtest.NewNullLogger()
	server := startMetricsEndpoint(g, supervisor, log)
	if server == nil {
		var reason string
		if entry := hook.LastEntry(); entry != nil {
			reason = entry.Message
		}
		t.Fatalf("endpoint did not start: %q", reason)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server
}

func scrapeEndpoint(t *testing.T, client *http.Client, url string) (int, string) {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", url, err)
	}
	return resp.StatusCode, string(body)
}

func testHTTPClient() *http.Client { return &http.Client{Timeout: 10 * time.Second} }

func TestEndpointConfigDefaults(t *testing.T) {
	sections, err := config_parser.Parse("global{} routing{}")
	if err != nil {
		t.Fatal(err)
	}
	conf, err := config.New(sections)
	if err != nil {
		t.Fatal(err)
	}
	if got := conf.Global.EndpointPrometheusPath; got != "/metrics" {
		t.Errorf("endpoint_prometheus_path default: got=%q want=%q", got, "/metrics")
	}
	if got := conf.Global.EndpointListenAddress; got != "" {
		t.Errorf("endpoint_listen_address default: got=%q want empty", got)
	}
}

func TestEndpointConfigKeys(t *testing.T) {
	sections, err := config_parser.Parse(`global {
  endpoint_listen_address: '127.0.0.1:5556'
  endpoint_username: 'user'
  endpoint_password_file: '/etc/dae/password'
  endpoint_tls_certificate: '/etc/dae/cert.pem'
  endpoint_tls_key: '/etc/dae/key.pem'
  endpoint_prometheus_path: '/custom'
} routing{}`)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := config.New(sections)
	if err != nil {
		t.Fatal(err)
	}
	g := conf.Global
	for _, tc := range []struct{ key, got, want string }{
		{"endpoint_listen_address", g.EndpointListenAddress, "127.0.0.1:5556"},
		{"endpoint_username", g.EndpointUsername, "user"},
		{"endpoint_password_file", g.EndpointPasswordFile, "/etc/dae/password"},
		{"endpoint_tls_certificate", g.EndpointTlsCertificate, "/etc/dae/cert.pem"},
		{"endpoint_tls_key", g.EndpointTlsKey, "/etc/dae/key.pem"},
		{"endpoint_prometheus_path", g.EndpointPrometheusPath, "/custom"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: got=%q want=%q", tc.key, tc.got, tc.want)
		}
	}
}

func TestMetricsStateFollowsActiveGeneration(t *testing.T) {
	first := newTestRuntimeGeneration()
	supervisor := newRuntimeSupervisor(first)
	state := metrics.NewState(activeControlPlane(supervisor))
	want := func(step string, plane *control.ControlPlane) {
		t.Helper()
		if got := state.GetControlPlane(); got != plane {
			t.Fatalf("after %s: got=%p want=%p", step, got, plane)
		}
	}
	want("start", first.controlPlane)

	second := newTestRuntimeGeneration()
	if err := supervisor.installPrepared(second); err != nil {
		t.Fatal(err)
	}
	want("installPrepared", first.controlPlane)
	retiring, err := supervisor.publishPrepared(second)
	if err != nil {
		t.Fatal(err)
	}
	want("publishPrepared", second.controlPlane)
	supervisor.markRetirementComplete(retiring)

	third := newTestRuntimeGeneration()
	if err := supervisor.installPrepared(third); err != nil {
		t.Fatal(err)
	}
	supervisor.rollbackPrepared(third)
	want("rollbackPrepared", second.controlPlane)

	if err := supervisor.replaceActive(third); err != nil {
		t.Fatal(err)
	}
	want("replaceActive", third.controlPlane)

	supervisor.shutdown()
	want("shutdown", nil)
}

func TestStartMetricsEndpointServesUnusualPaths(t *testing.T) {
	for _, tc := range []struct{ configured, request string }{
		{"/dae metrics", "/dae%20metrics"},
		{"/metrics/{x", "/metrics/%7Bx"},
		{"metrics", "/metrics"},
	} {
		t.Run(tc.configured, func(t *testing.T) {
			g := &config.Global{
				EndpointListenAddress:  "127.0.0.1:0",
				EndpointUsername:       "dae",
				EndpointPasswordFile:   writePasswordFile(t, "secret", 0o600),
				EndpointPrometheusPath: tc.configured,
			}
			server := startTestEndpoint(t, g, newRuntimeSupervisor(newTestRuntimeGeneration()))
			if strings.HasSuffix(server.Addr, ":0") {
				t.Fatalf("Addr is not the bound address: %q", server.Addr)
			}
			base := "http://" + server.Addr
			if code, _ := scrapeEndpoint(t, testHTTPClient(), base+tc.request); code != http.StatusUnauthorized {
				t.Errorf("without credentials: status=%d want=401", code)
			}
			if code, _ := scrapeEndpoint(t, testHTTPClient(), base+"/other"); code != http.StatusNotFound {
				t.Errorf("unknown path without credentials: status=%d want=404", code)
			}
			authed := "http://dae:secret@" + server.Addr + tc.request
			code, body := scrapeEndpoint(t, testHTTPClient(), authed)
			if code != http.StatusOK || !strings.Contains(body, "dae_runtime_upload_bytes_total") {
				t.Errorf("with credentials: status=%d, runtime metrics present=%v", code, strings.Contains(body, "dae_runtime_upload_bytes_total"))
			}
		})
	}
}

// brokenResponse makes each write fail, which promhttp reports to its error log.
type brokenResponse struct{ http.ResponseWriter }

func (brokenResponse) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestScrapeErrorsAreLoggedAsErrors(t *testing.T) {
	log, hook := logtest.NewNullLogger()
	server := startMetricsEndpoint(&config.Global{EndpointListenAddress: "127.0.0.1:0"}, newRuntimeSupervisor(nil), log)
	if server == nil {
		t.Fatal("endpoint did not start")
	}
	t.Cleanup(func() { _ = server.Close() })
	hook.Reset()
	server.Handler.ServeHTTP(brokenResponse{httptest.NewRecorder()}, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	entry := hook.LastEntry()
	if entry == nil {
		t.Fatal("the scrape error was not logged")
	}
	if entry.Level != logrus.ErrorLevel || !strings.Contains(entry.Message, io.ErrClosedPipe.Error()) {
		t.Errorf("got %s %q, want an Error entry that names the cause", entry.Level, entry.Message)
	}
}

func TestScrapeFollowsShutdown(t *testing.T) {
	supervisor := newRuntimeSupervisor(newTestRuntimeGeneration())
	server := startTestEndpoint(t, &config.Global{EndpointListenAddress: "127.0.0.1:0"}, supervisor)
	url := "http://" + server.Addr + "/metrics"
	if _, body := scrapeEndpoint(t, testHTTPClient(), url); !strings.Contains(body, "dae_") {
		t.Fatal("no dae_ metrics with an active control plane")
	}
	supervisor.shutdown()
	code, body := scrapeEndpoint(t, testHTTPClient(), url)
	if code != http.StatusOK || !strings.Contains(body, "process_") {
		t.Errorf("after shutdown: status=%d, process_ present=%v", code, strings.Contains(body, "process_"))
	}
	if strings.Contains(body, "dae_") {
		t.Error("dae_ metrics present after shutdown")
	}
}

func TestScrapeWithoutControlPlane(t *testing.T) {
	stopped := newRuntimeSupervisor(newTestRuntimeGeneration())
	stopped.shutdown()
	for name, supervisor := range map[string]*runtimeSupervisor{
		"no generation":  newRuntimeSupervisor(nil),
		"after shutdown": stopped,
	} {
		t.Run(name, func(t *testing.T) {
			server := startTestEndpoint(t, &config.Global{EndpointListenAddress: "127.0.0.1:0"}, supervisor)
			code, body := scrapeEndpoint(t, testHTTPClient(), "http://"+server.Addr+"/metrics")
			if code != http.StatusOK {
				t.Fatalf("status=%d want=200", code)
			}
			for _, want := range []string{"process_cpu_seconds_total", "go_goroutines"} {
				if !strings.Contains(body, want) {
					t.Errorf("missing %s", want)
				}
			}
			if strings.Contains(body, "dae_") {
				t.Error("dae_ metrics present without a control plane")
			}
		})
	}
}
