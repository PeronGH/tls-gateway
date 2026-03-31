package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidate(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	writeFile(t, certFile)
	writeFile(t, keyFile)

	cfg := &File{
		Listeners: []Listener{
			{
				Name:    "https",
				Address: "127.0.0.1:443",
				DefaultRoute: &Route{
					CertFile: certFile,
					KeyFile:  keyFile,
					Backends: []string{"127.0.0.1:8080"},
				},
				Routes: []Route{
					{
						SNI:      "app.example.com",
						CertFile: certFile,
						KeyFile:  keyFile,
						Backends: []string{"127.0.0.1:8081"},
					},
					{
						Wildcard: "*.example.com",
						CertFile: certFile,
						KeyFile:  keyFile,
						Backends: []string{"127.0.0.1:8082"},
					},
				},
			},
		},
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestValidateRejectsDuplicateSNI(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	writeFile(t, certFile)
	writeFile(t, keyFile)

	cfg := &File{
		Listeners: []Listener{
			{
				Name:    "https",
				Address: "127.0.0.1:443",
				Routes: []Route{
					{SNI: "App.Example.com", CertFile: certFile, KeyFile: keyFile, Backends: []string{"127.0.0.1:8080"}},
					{SNI: "app.example.com", CertFile: certFile, KeyFile: keyFile, Backends: []string{"127.0.0.1:8081"}},
				},
			},
		},
	}

	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() expected error")
	}
}

func TestValidateRejectsMissingFiles(t *testing.T) {
	t.Parallel()

	cfg := &File{
		Listeners: []Listener{
			{
				Name:    "https",
				Address: "127.0.0.1:443",
				Routes: []Route{
					{SNI: "app.example.com", CertFile: "cert.pem", KeyFile: "key.pem", Backends: []string{"127.0.0.1:8080"}},
				},
			},
		},
	}

	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() expected error")
	}
}

func TestValidateRejectsDuplicateAddress(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	writeFile(t, certFile)
	writeFile(t, keyFile)

	cfg := &File{
		Listeners: []Listener{
			{Name: "one", Address: "127.0.0.1:443"},
			{Name: "two", Address: "127.0.0.1:443"},
		},
	}

	err := withDefaultRoute(cfg, certFile, keyFile).Validate()
	if err == nil {
		t.Fatal("Validate() expected error")
	}
}

func withDefaultRoute(cfg *File, certFile string, keyFile string) *File {
	for idx := range cfg.Listeners {
		cfg.Listeners[idx].DefaultRoute = &Route{
			CertFile: certFile,
			KeyFile:  keyFile,
			Backends: []string{"127.0.0.1:8080"},
		}
	}
	return cfg
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatalf("WriteFile(%s) error = %v", path, err)
	}
}
