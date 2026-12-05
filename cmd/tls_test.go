package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/mustbreak/internal/fixture"
)

// writeClientPair writes a self-signed client certificate and its key to
// dir and returns the certificate, the paths and a pool that trusts it.
func writeClientPair(t *testing.T, dir string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mustbreak"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
	write(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	write(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certPath, keyPath, pool
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMutualTLS(t *testing.T) {
	pdp := fixture.NewPDP(fixture.PDPVuln{})
	defer pdp.Close()
	dir := t.TempDir()
	certPath, keyPath, clients := writeClientPair(t, dir)

	srv := httptest.NewUnstartedServer(pdp.Server.Config.Handler)
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	caPath := filepath.Join(dir, "server-ca.pem")
	write(t, caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))

	args := []string{"pdp", "--url", srv.URL, "--case", "MB-20", "--fail-on", "must", "--cacert", caPath}
	out, err := execute(append(args, "--cert", certPath, "--key", keyPath)...)
	if err != nil || !strings.Contains(out, "PASS") {
		t.Fatalf("with a client certificate: %v\n%s", err, out)
	}
	// Without the certificate the handshake fails, so the case cannot run.
	if _, err := execute(args...); err == nil {
		t.Fatal("without a client certificate: got no error")
	}
	// The system roots do not trust the test server.
	if _, err := execute("pdp", "--url", srv.URL, "--case", "MB-20", "--fail-on", "must", "--cert", certPath, "--key", keyPath); err == nil {
		t.Fatal("without --cacert: got no error")
	}
}

func TestClientTLSFlagErrors(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, _ := writeClientPair(t, dir)
	empty := filepath.Join(dir, "empty.pem")
	write(t, empty, []byte("no certificate here\n"))
	for _, fl := range []flags{
		{cert: certPath},
		{key: keyPath},
		{cert: certPath, key: empty},
		{cacert: empty},
		{cacert: filepath.Join(dir, "missing.pem")},
	} {
		if _, err := clientTLS(fl); err == nil {
			t.Errorf("%+v: got no error", fl)
		}
	}
	cfg, err := clientTLS(flags{cert: certPath, key: keyPath})
	if err != nil || len(cfg.Certificates) != 1 || cfg.InsecureSkipVerify {
		t.Fatalf("cert and key: %v %+v", err, cfg)
	}
}
