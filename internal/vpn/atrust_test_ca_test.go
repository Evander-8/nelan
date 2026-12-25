package vpn

import (
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// trustTestServerCert adds the test server certificate to NELAN_CA_CERT when
// strict gateway TLS verification is present, and is harmless on branches
// without it.
func trustTestServerCert(t *testing.T, srv *httptest.Server) {
	t.Helper()
	cert := srv.Certificate()
	if cert == nil {
		t.Fatal("test server has no certificate")
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	caPath := filepath.Join(t.TempDir(), "test-ca.pem")
	if err := os.WriteFile(caPath, data, 0o600); err != nil {
		t.Fatalf("write test CA: %v", err)
	}
	t.Setenv("NELAN_CA_CERT", caPath)
}
