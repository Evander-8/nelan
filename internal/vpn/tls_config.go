package vpn

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"strings"

	utls "github.com/refraction-networking/utls"
)

const envCACertPath = "NELAN_CA_CERT"

func gatewayRootCAs() (*x509.CertPool, error) {
	caPath := strings.TrimSpace(os.Getenv(envCACertPath))
	if caPath == "" {
		return nil, nil
	}
	pemData, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("无法读取 %s 指定的 CA 证书文件: %w", envCACertPath, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, fmt.Errorf("%s 指定的 CA 证书文件不含有效的 PEM 证书", envCACertPath)
	}
	return pool, nil
}

func gatewayTLSConfig(serverName string) (*tls.Config, error) {
	pool, err := gatewayRootCAs()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}, nil
}

func gatewayUTLSConfig(serverName string) (*utls.Config, error) {
	pool, err := gatewayRootCAs()
	if err != nil {
		return nil, err
	}
	return &utls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
	}, nil
}

type errorRoundTripper struct {
	err error
}

func (rt errorRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, rt.err
}
