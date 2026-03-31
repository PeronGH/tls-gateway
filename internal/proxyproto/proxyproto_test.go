package proxyproto

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"testing"
)

func TestBuildIPv4WithTLVs(t *testing.T) {
	t.Parallel()

	src := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 54321}
	dst := &net.TCPAddr{IP: net.IPv4(198, 51, 100, 20), Port: 443}
	state := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
		ServerName:       "app.example.com",
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "client.example.com"}}},
	}

	header, err := Build(src, dst, state, Config{IncludeTLSTLVs: true})
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}

	if len(header) == 0 {
		t.Fatal("Build() returned empty header")
	}

	if got, want := header[12], byte(0x21); got != want {
		t.Fatalf("version command = %x, want %x", got, want)
	}
	if got, want := header[13], byte(0x11); got != want {
		t.Fatalf("family = %x, want %x", got, want)
	}
}

func TestBuildRejectsFamilyMismatch(t *testing.T) {
	t.Parallel()

	src := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 1234}
	dst := &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443}

	if _, err := Build(src, dst, tls.ConnectionState{}, Config{}); err == nil {
		t.Fatal("Build() expected error")
	}
}
