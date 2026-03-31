package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type File struct {
	Listeners []Listener `yaml:"listeners"`
}

type Listener struct {
	Name         string  `yaml:"name"`
	Address      string  `yaml:"address"`
	DefaultRoute *Route  `yaml:"default_route"`
	Routes       []Route `yaml:"routes"`
}

type Route struct {
	SNI           string      `yaml:"sni"`
	Wildcard      string      `yaml:"wildcard"`
	CertFile      string      `yaml:"cert_file"`
	KeyFile       string      `yaml:"key_file"`
	Backends      []string    `yaml:"backends"`
	ProxyProtocol ProxyConfig `yaml:"proxy_protocol"`
}

type ProxyConfig struct {
	Mode           string `yaml:"mode"`
	IncludeTLSTLVs bool   `yaml:"include_tls_tlvs"`
}

func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	var cfg File
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("decode yaml: %w", err)
	}

	cfg.resolveRelativePaths(filepath.Dir(path))

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

func (f *File) Validate() error {
	if len(f.Listeners) == 0 {
		return errors.New("config must define at least one listener")
	}

	addresses := make(map[string]struct{}, len(f.Listeners))
	for idx := range f.Listeners {
		if err := f.Listeners[idx].validate(); err != nil {
			return fmt.Errorf("listener %q: %w", f.Listeners[idx].Name, err)
		}

		if _, exists := addresses[f.Listeners[idx].Address]; exists {
			return fmt.Errorf("duplicate listener address %q", f.Listeners[idx].Address)
		}
		addresses[f.Listeners[idx].Address] = struct{}{}
	}

	return nil
}

func (l *Listener) validate() error {
	if strings.TrimSpace(l.Name) == "" {
		return errors.New("name is required")
	}
	if strings.TrimSpace(l.Address) == "" {
		return errors.New("address is required")
	}
	if _, err := net.ResolveTCPAddr("tcp", l.Address); err != nil {
		return fmt.Errorf("invalid address: %w", err)
	}

	exact := make(map[string]struct{}, len(l.Routes))
	wildcards := make(map[string]struct{}, len(l.Routes))

	for idx := range l.Routes {
		route := &l.Routes[idx]
		if err := route.validate(false); err != nil {
			return fmt.Errorf("route %d: %w", idx, err)
		}

		if route.SNI != "" {
			if _, exists := exact[normalizeServerName(route.SNI)]; exists {
				return fmt.Errorf("duplicate sni route %q", route.SNI)
			}
			exact[normalizeServerName(route.SNI)] = struct{}{}
		}

		if route.Wildcard != "" {
			if _, exists := wildcards[normalizeServerName(route.Wildcard)]; exists {
				return fmt.Errorf("duplicate wildcard route %q", route.Wildcard)
			}
			wildcards[normalizeServerName(route.Wildcard)] = struct{}{}
		}
	}

	if l.DefaultRoute != nil {
		if err := l.DefaultRoute.validate(true); err != nil {
			return fmt.Errorf("default_route: %w", err)
		}
	}

	return nil
}

func (r *Route) validate(isDefault bool) error {
	if isDefault {
		if r.SNI != "" || r.Wildcard != "" {
			return errors.New("default route cannot define sni or wildcard")
		}
	} else {
		if (r.SNI == "") == (r.Wildcard == "") {
			return errors.New("route must define exactly one of sni or wildcard")
		}
	}

	if r.Wildcard != "" && !validWildcard(r.Wildcard) {
		return fmt.Errorf("invalid wildcard %q", r.Wildcard)
	}

	if strings.TrimSpace(r.CertFile) == "" {
		return errors.New("cert_file is required")
	}
	if strings.TrimSpace(r.KeyFile) == "" {
		return errors.New("key_file is required")
	}

	if len(r.Backends) == 0 {
		return errors.New("at least one backend is required")
	}
	for _, backend := range r.Backends {
		if _, err := net.ResolveTCPAddr("tcp", backend); err != nil {
			return fmt.Errorf("invalid backend %q: %w", backend, err)
		}
	}

	mode := r.ProxyProtocol.Mode
	if mode == "" {
		mode = "none"
	}
	if mode != "none" && mode != "v2" {
		return fmt.Errorf("invalid proxy protocol mode %q", r.ProxyProtocol.Mode)
	}

	if _, err := os.Stat(r.CertFile); err != nil {
		return fmt.Errorf("cert_file %q: %w", r.CertFile, err)
	}
	if _, err := os.Stat(r.KeyFile); err != nil {
		return fmt.Errorf("key_file %q: %w", r.KeyFile, err)
	}

	return nil
}

func validWildcard(value string) bool {
	value = normalizeServerName(value)
	if !strings.HasPrefix(value, "*.") {
		return false
	}

	suffix := strings.TrimPrefix(value, "*.")
	if suffix == "" || strings.Contains(suffix, "*") {
		return false
	}

	return !strings.HasPrefix(suffix, ".") && strings.ContainsRune(suffix, '.')
}

func normalizeServerName(name string) string {
	name = strings.TrimSpace(strings.TrimSuffix(name, "."))
	return strings.ToLower(name)
}

func (f *File) resolveRelativePaths(baseDir string) {
	for idx := range f.Listeners {
		resolveRoutePaths(f.Listeners[idx].DefaultRoute, baseDir)
		for routeIdx := range f.Listeners[idx].Routes {
			resolveRoutePaths(&f.Listeners[idx].Routes[routeIdx], baseDir)
		}
	}
}

func resolveRoutePaths(route *Route, baseDir string) {
	if route == nil {
		return
	}
	if route.CertFile != "" && !filepath.IsAbs(route.CertFile) {
		route.CertFile = filepath.Join(baseDir, route.CertFile)
	}
	if route.KeyFile != "" && !filepath.IsAbs(route.KeyFile) {
		route.KeyFile = filepath.Join(baseDir, route.KeyFile)
	}
}
