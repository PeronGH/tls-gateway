package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMatchRoute(t *testing.T) {
	t.Parallel()

	routeExact := &routeState{name: "exact"}
	routeWildcard := &routeState{name: "wild"}
	routeDefault := &routeState{name: "default"}

	state := &listenerState{
		exact: map[string]*routeState{
			"app.example.com": routeExact,
		},
		wild: []wildcardRoute{
			{suffix: "example.com", route: routeWildcard},
		},
		def: routeDefault,
	}

	got, _, err := state.matchRoute("app.example.com")
	if err != nil || got != routeExact {
		t.Fatalf("exact route mismatch: got %v err %v", got, err)
	}

	got, _, err = state.matchRoute("api.example.com")
	if err != nil || got != routeWildcard {
		t.Fatalf("wildcard route mismatch: got %v err %v", got, err)
	}

	got, _, err = state.matchRoute("other.test")
	if err != nil || got != routeDefault {
		t.Fatalf("default route mismatch: got %v err %v", got, err)
	}

	state.def = nil
	if _, _, err := state.matchRoute("foo.bar.example.com"); err == nil {
		t.Fatal("expected nested wildcard miss")
	}
}

func TestServerReloadKeepsWorkingConfig(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certFile, keyFile := writeCert(t, dir, "app.example.com")
	configFile := filepath.Join(dir, "config.yaml")

	writeConfig(t, configFile, certFile, keyFile, "127.0.0.1:0", "127.0.0.1:65530")

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	srv, err := New(configFile, logger)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer srv.shutdown()

	if err := os.WriteFile(configFile, []byte("listeners:\n  - bad"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if err := srv.Reload(); err == nil {
		t.Fatal("Reload() expected error")
	}
}

func TestEndToEndProxy(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certFile, keyFile := writeCert(t, dir, "app.example.com")

	backendListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	defer backendListener.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := backendListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		buf := make([]byte, 4)
		if _, err := conn.Read(buf); err != nil {
			return
		}
		if string(buf) != "ping" {
			return
		}
		_, _ = conn.Write([]byte("pong"))
	}()

	configFile := filepath.Join(dir, "config.yaml")
	writeConfig(t, configFile, certFile, keyFile, "127.0.0.1:0", backendListener.Addr().String())

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	srv, err := New(configFile, logger)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer srv.shutdown()

	var addr string
	srv.mu.Lock()
	for _, handle := range srv.handles {
		addr = handle.listener.Addr().String()
	}
	srv.mu.Unlock()

	client, err := tls.Dial("tcp", addr, &tls.Config{
		ServerName:         "app.example.com",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("tls.Dial() error = %v", err)
	}
	defer client.Close()

	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatalf("client.Write() error = %v", err)
	}

	buf := make([]byte, 4)
	if _, err := client.Read(buf); err != nil {
		t.Fatalf("client.Read() error = %v", err)
	}

	if got, want := string(buf), "pong"; got != want {
		t.Fatalf("response = %q, want %q", got, want)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("backend handler did not finish")
	}
}

func TestRunShutsDownOnContextCancel(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certFile, keyFile := writeCert(t, dir, "app.example.com")
	configFile := filepath.Join(dir, "config.yaml")
	writeConfig(t, configFile, certFile, keyFile, "127.0.0.1:0", "127.0.0.1:65530")

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	srv, err := New(configFile, logger)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := srv.Run(ctx, nil); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
}

func writeConfig(t *testing.T, path string, certFile string, keyFile string, address string, backend string) {
	t.Helper()

	data := strings.Join([]string{
		"listeners:",
		"  - name: https",
		"    address: " + address,
		"    routes:",
		"      - sni: app.example.com",
		"        cert_file: " + certFile,
		"        key_file: " + keyFile,
		"        backends:",
		"          - " + backend,
		"        proxy_protocol:",
		"          mode: none",
	}, "\n")

	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}

func writeCert(t *testing.T, dir string, commonName string) (string, string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{commonName},
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate() error = %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	certFile := filepath.Join(dir, commonName+".crt")
	keyFile := filepath.Join(dir, commonName+".key")

	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		t.Fatalf("WriteFile(cert) error = %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(key) error = %v", err)
	}

	return certFile, keyFile
}
