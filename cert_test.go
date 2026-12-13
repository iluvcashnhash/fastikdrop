package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func certificateFixture(t *testing.T, dir string, addresses ...string) *CertificateBundle {
	t.Helper()
	ips := make([]net.IP, len(addresses))
	for i, address := range addresses {
		ips[i] = net.ParseIP(address)
	}
	b, err := LoadCertificate(dir, ips)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parseTestCA(t *testing.T, b *CertificateBundle) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode(b.CACertPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("CA export must contain exactly one public certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestCertificateTrustAndLifetime(t *testing.T) {
	b := certificateFixture(t, t.TempDir(), "192.168.1.25", "10.0.0.2")
	ca := parseTestCA(t, b)
	if !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 || !ca.MaxPathLenZero {
		t.Fatal("root is not a constrained signing CA")
	}
	pub, ok := ca.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatal("expected a per-install P256 identity")
	}
	if !strings.HasPrefix(ca.Subject.CommonName, "FastikDrop Local ") || ca.Subject.CommonName != b.DisplayName {
		t.Fatal("missing installation identity")
	}
	if err := ca.CheckSignatureFrom(ca); err != nil {
		t.Fatal(err)
	}
	if len(b.TLS.Certificate) != 2 {
		t.Fatal("TLS chain must include leaf and local root")
	}
	leaf, err := x509.ParseCertificate(b.TLS.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, name := range []string{"localhost", "127.0.0.1", "192.168.1.25", "10.0.0.2"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Fatalf("local trust for %s: %v", name, err)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: x509.NewCertPool(), DNSName: "localhost"}); err == nil {
		t.Fatal("leaf trusted without installation CA")
	}
	if leaf.NotAfter.Sub(leaf.NotBefore) > 365*24*time.Hour {
		t.Fatal("leaf validity exceeds 365 days")
	}
	if ca.NotAfter.Before(time.Now().AddDate(4, 11, 0)) || ca.NotAfter.After(time.Now().AddDate(5, 0, 1)) {
		t.Fatal("root lifetime must be five years")
	}
	if leaf.IsCA {
		t.Fatal("server leaf can sign other certificates")
	}
	sum := sha256.Sum256(ca.Raw)
	if strings.ReplaceAll(strings.ToLower(b.Fingerprint), ":", "") != hex.EncodeToString(sum[:]) || len(strings.Split(b.Fingerprint, ":")) != 32 {
		t.Fatal("incorrect displayed SHA256 fingerprint")
	}
}

func TestCertificateReusesIdentityAndLeaf(t *testing.T) {
	dir := t.TempDir()
	a := certificateFixture(t, dir, "192.168.1.25", "10.0.0.2")
	b := certificateFixture(t, dir, "10.0.0.2", "192.168.1.25", "192.168.1.25")
	if !bytes.Equal(a.CACertPEM, b.CACertPEM) || !bytes.Equal(a.TLS.Certificate[0], b.TLS.Certificate[0]) {
		t.Fatal("restart replaced a valid installation identity or leaf")
	}
	if !bytes.Equal(a.MobileConfig, b.MobileConfig) {
		t.Fatal("profile identity changed across restart")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
			t.Fatalf("private state %s has permissions %o", entry.Name(), info.Mode().Perm())
		}
	}
}

func TestCertificateUpdatesLocalAddresses(t *testing.T) {
	dir := t.TempDir()
	a := certificateFixture(t, dir, "192.168.1.25")
	b := certificateFixture(t, dir, "192.168.1.26")
	if !bytes.Equal(a.CACertPEM, b.CACertPEM) {
		t.Fatal("IP change replaced trusted root")
	}
	if bytes.Equal(a.TLS.Certificate[0], b.TLS.Certificate[0]) {
		t.Fatal("missing IP did not renew leaf")
	}
	leaf, err := x509.ParseCertificate(b.TLS.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("192.168.1.26"); err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("192.168.1.25"); err == nil {
		t.Fatal("obsolete IP retained")
	}
}

func TestCertificateProfileHasNoPrivateKey(t *testing.T) {
	b := certificateFixture(t, t.TempDir(), "192.168.1.25")
	ca := parseTestCA(t, b)
	if bytes.Contains(b.MobileConfig, []byte("PRIVATE KEY")) || bytes.Contains(b.CACertPEM, []byte("PRIVATE KEY")) {
		t.Fatal("private key exported")
	}
	decoder := xml.NewDecoder(bytes.NewReader(b.MobileConfig))
	dataBlocks, rootPayloads := 0, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local == "data" {
			var text string
			if err := decoder.DecodeElement(&text, &start); err != nil {
				t.Fatal(err)
			}
			der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(der, ca.Raw) {
				t.Fatal("profile data is not exclusively the public CA")
			}
			dataBlocks++
		}
		if start.Name.Local == "string" {
			var text string
			if err := decoder.DecodeElement(&text, &start); err != nil {
				t.Fatal(err)
			}
			if text == "com.apple.security.root" {
				rootPayloads++
			}
		}
	}
	if dataBlocks != 1 || rootPayloads != 1 {
		t.Fatal("invalid Apple root certificate profile")
	}
}

func TestCertificateDifferentInstallations(t *testing.T) {
	a := certificateFixture(t, t.TempDir())
	b := certificateFixture(t, t.TempDir())
	if bytes.Equal(a.CACertPEM, b.CACertPEM) || a.DisplayName == b.DisplayName {
		t.Fatal("installations share trust identity")
	}
}

func TestCertificateRenewsExpiringLeaf(t *testing.T) {
	dir := t.TempDir()
	a := certificateFixture(t, dir)
	rootPEM, err := os.ReadFile(filepath.Join(dir, "root-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	rootPair, err := tls.X509KeyPair(rootPEM, rootPEM)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootPair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(a.TLS.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	leaf.NotAfter = time.Now().Add(6 * 24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, leaf, root, leaf.PublicKey, rootPair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(a.TLS.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	state := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	if err := os.WriteFile(filepath.Join(dir, "server.pem"), state, 0600); err != nil {
		t.Fatal(err)
	}
	b := certificateFixture(t, dir)
	if bytes.Equal(der, b.TLS.Certificate[0]) || !bytes.Equal(a.CACertPEM, b.CACertPEM) {
		t.Fatal("expiring leaf not renewed under existing root")
	}
}

func TestCertificateCorruptRootFailsClosed(t *testing.T) {
	dir := t.TempDir()
	certificateFixture(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "root-ca.pem"), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertificate(dir, nil); err == nil {
		t.Fatal("corrupt trusted identity silently replaced")
	}
}

func TestCertificateRejectsNonLocalIPs(t *testing.T) {
	for _, address := range []string{"8.8.8.8", "0.0.0.0", "::1", "invalid"} {
		t.Run(address, func(t *testing.T) {
			if _, err := LoadCertificate(t.TempDir(), []net.IP{net.ParseIP(address)}); err == nil {
				t.Fatal("nonlocal IPv4 accepted")
			}
		})
	}
}

func TestPublishNoReplacePreservesExistingFile(t *testing.T) {
	dir := t.TempDir()
	part, dest := filepath.Join(dir, "часть.part"), filepath.Join(dir, "Алиса.mov")
	if err := os.WriteFile(part, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := publishNoReplace(part, dest); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("expected existence error, got %v", err)
	}
	for path, want := range map[string]string{part: "new", dest: "old"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("publication corrupted %s: %s %v", path, got, err)
		}
	}
	if err := os.Remove(dest); err != nil {
		t.Fatal(err)
	}
	if err := publishNoReplace(part, dest); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(part); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("published partial still exists", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != "new" {
		t.Fatal("published bytes differ", err)
	}
}
