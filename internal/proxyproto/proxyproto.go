package proxyproto

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

const (
	versionCommandProxy = 0x21
	familyTCPv4         = 0x11
	familyTCPv6         = 0x21

	tlvAuthority  = 0x02
	tlvSSL        = 0x20
	tlvSSLVersion = 0x21
	tlvSSLCN      = 0x22
	tlvSSLCipher  = 0x23

	clientSSL      = 0x01
	clientCertConn = 0x02
	verifySuccess  = 0x00000000
	verifyUnknown  = 0xffffffff
)

var signature = []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}

type Config struct {
	IncludeTLSTLVs bool
}

func Build(src, dst net.Addr, state tls.ConnectionState, cfg Config) ([]byte, error) {
	srcTCP, ok := src.(*net.TCPAddr)
	if !ok {
		return nil, fmt.Errorf("unsupported source addr %T", src)
	}
	dstTCP, ok := dst.(*net.TCPAddr)
	if !ok {
		return nil, fmt.Errorf("unsupported destination addr %T", dst)
	}

	family, addressBytes, err := encodeAddresses(srcTCP, dstTCP)
	if err != nil {
		return nil, err
	}

	tlvs := make([]byte, 0)
	if cfg.IncludeTLSTLVs {
		if state.ServerName != "" {
			tlvs = appendTLV(tlvs, tlvAuthority, []byte(state.ServerName))
		}

		sslValue := make([]byte, 0)
		clientFlags := byte(clientSSL)
		verify := uint32(verifyUnknown)
		if hasPeerCert(state.PeerCertificates) {
			clientFlags |= clientCertConn
			verify = verifySuccess
		}

		sslValue = append(sslValue, clientFlags)
		var verifyBuf [4]byte
		binary.BigEndian.PutUint32(verifyBuf[:], verify)
		sslValue = append(sslValue, verifyBuf[:]...)
		sslValue = appendTLV(sslValue, tlvSSLVersion, []byte(tls.VersionName(state.Version)))
		sslValue = appendTLV(sslValue, tlvSSLCipher, []byte(tls.CipherSuiteName(state.CipherSuite)))
		if cn := leafCommonName(state.PeerCertificates); cn != "" {
			sslValue = appendTLV(sslValue, tlvSSLCN, []byte(cn))
		}
		tlvs = appendTLV(tlvs, tlvSSL, sslValue)
	}

	length := len(addressBytes) + len(tlvs)
	if length > 0xffff {
		return nil, errors.New("proxy header too large")
	}

	out := make([]byte, 0, len(signature)+4+length)
	out = append(out, signature...)
	out = append(out, versionCommandProxy, family)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(length))
	out = append(out, lenBuf[:]...)
	out = append(out, addressBytes...)
	out = append(out, tlvs...)

	return out, nil
}

func encodeAddresses(src, dst *net.TCPAddr) (byte, []byte, error) {
	src4 := src.IP.To4()
	dst4 := dst.IP.To4()
	if src4 != nil && dst4 != nil {
		out := make([]byte, 0, 12)
		out = append(out, src4...)
		out = append(out, dst4...)
		var ports [4]byte
		binary.BigEndian.PutUint16(ports[0:2], uint16(src.Port))
		binary.BigEndian.PutUint16(ports[2:4], uint16(dst.Port))
		out = append(out, ports[:]...)
		return familyTCPv4, out, nil
	}
	if (src4 != nil) != (dst4 != nil) {
		return 0, nil, errors.New("source and destination IP family must match")
	}

	src16 := src.IP.To16()
	dst16 := dst.IP.To16()
	if src16 != nil && dst16 != nil {
		out := make([]byte, 0, 36)
		out = append(out, src16...)
		out = append(out, dst16...)
		var ports [4]byte
		binary.BigEndian.PutUint16(ports[0:2], uint16(src.Port))
		binary.BigEndian.PutUint16(ports[2:4], uint16(dst.Port))
		out = append(out, ports[:]...)
		return familyTCPv6, out, nil
	}

	return 0, nil, errors.New("source and destination IP family must match")
}

func appendTLV(dst []byte, kind byte, value []byte) []byte {
	dst = append(dst, kind)
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(value)))
	dst = append(dst, size[:]...)
	dst = append(dst, value...)
	return dst
}

func hasPeerCert(certs []*x509.Certificate) bool {
	return len(certs) > 0
}

func leafCommonName(certs []*x509.Certificate) string {
	if len(certs) == 0 {
		return ""
	}
	return certs[0].Subject.CommonName
}
