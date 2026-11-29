package cfapi

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	utls "github.com/refraction-networking/utls"
)

// The consumer /reg endpoint answers 429 to ClientHellos that do not look
// like the Android app (Conscrypt, TLS 1.2 only). The handshake and
// ClientHello spec below are adapted from wgcf, cloudflare/api.go
// (v0a5641, 2026-09): https://github.com/ViRb3/wgcf
//
// Copyright (c) 2020 ViRb3. Licensed under the MIT License; see
// https://github.com/ViRb3/wgcf/blob/master/LICENSE.

const tlsHandshakeTimeout = 10 * time.Second

var (
	androidSessionCache = utls.NewLRUClientSessionCache(32)
	baseDialer          = &net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}
)

func newAndroidTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialTLSContext:        dialAndroidTLS,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: 30 * time.Second,
	}
}

func dialAndroidTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	raw, err := baseDialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		raw.Close()
		return nil, err
	}
	hctx, cancel := context.WithTimeout(ctx, tlsHandshakeTimeout)
	defer cancel()

	conn := utls.UClient(raw, &utls.Config{
		ServerName:         host,
		ClientSessionCache: androidSessionCache,
		MinVersion:         utls.VersionTLS12,
		MaxVersion:         utls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
	}, utls.HelloCustom)
	if err := conn.ApplyPreset(androidHelloSpec()); err != nil {
		raw.Close()
		return nil, fmt.Errorf("apply tls fingerprint: %w", err)
	}
	// Conscrypt sends an empty session ID on a fresh TLS 1.2 connection.
	conn.HandshakeState.Hello.SessionId = nil
	if err := conn.BuildHandshakeState(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("build client hello: %w", err)
	}
	if sessionTicketPresent(conn) {
		id := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, id); err != nil {
			raw.Close()
			return nil, err
		}
		conn.HandshakeState.Hello.SessionId = id
		if err := conn.MarshalClientHello(); err != nil {
			raw.Close()
			return nil, fmt.Errorf("marshal client hello: %w", err)
		}
	}
	if err := conn.HandshakeContext(hctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	return conn, nil
}

func sessionTicketPresent(conn *utls.UConn) bool {
	for _, ext := range conn.Extensions {
		if t, ok := ext.(*utls.SessionTicketExtension); ok {
			return len(t.Ticket) != 0
		}
	}
	return false
}

func androidHelloSpec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12,
		TLSVersMax: utls.VersionTLS12,
		CipherSuites: []uint16{
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
		CompressionMethods: []uint8{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateNever},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384}},
			&utls.SupportedPointsExtension{SupportedPoints: []uint8{0}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}},
			&utls.StatusRequestExtension{},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256,
				utls.PSSWithSHA256,
				utls.PKCS1WithSHA256,
				utls.ECDSAWithP384AndSHA384,
				utls.PSSWithSHA384,
				utls.PKCS1WithSHA384,
				utls.PSSWithSHA512,
				utls.PKCS1WithSHA512,
				utls.PKCS1WithSHA1,
			}},
			&utls.UtlsPaddingExtension{GetPaddingLen: utls.BoringPaddingStyle},
		},
	}
}
