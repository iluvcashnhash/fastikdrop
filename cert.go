package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// CertificateBundle exposes only the public installation CA in downloadable
// fields. TLS.PrivateKey and the persisted key files must never be served.
type CertificateBundle struct {
	TLS          tls.Certificate
	CACertPEM    []byte
	MobileConfig []byte
	Fingerprint  string
	DisplayName  string
}

// LoadCertificate keeps an installation's trust identity stable while renewing
// its server leaf whenever local addresses change or expiration approaches.
func LoadCertificate(dataDir string, ips []net.IP) (*CertificateBundle, error) {
	addresses, err := certificateAddresses(ips)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("create certificate directory: %w", err)
	}
	rootPath := filepath.Join(dataDir, "root-ca.pem")
	rootState, err := os.ReadFile(rootPath)
	if errors.Is(err, fs.ErrNotExist) {
		rootState, err = createInstallationCA()
		if err != nil {
			return nil, err
		}
		err = writeCertificateState(rootPath, rootState, false)
		if errors.Is(err, fs.ErrExist) {
			// Another process won first-run creation. Reuse its trust identity.
			rootState, err = os.ReadFile(rootPath)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("load installation CA: %w", err)
	}
	if err := os.Chmod(rootPath, 0600); err != nil {
		return nil, fmt.Errorf("secure installation CA: %w", err)
	}
	rootPair, err := tls.X509KeyPair(rootState, rootState)
	if err != nil {
		return nil, fmt.Errorf("invalid installation CA; preserve the file for recovery: %w", err)
	}
	if len(rootPair.Certificate) != 1 {
		return nil, errors.New("invalid installation CA chain")
	}
	root, err := x509.ParseCertificate(rootPair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse installation CA: %w", err)
	}
	rootKey, ok := rootPair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || rootKey.Curve != elliptic.P256() || !root.IsCA || !root.BasicConstraintsValid || root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("installation CA must be an ECDSA P256 signing certificate")
	}
	if err := root.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("invalid installation CA signature: %w", err)
	}
	now := time.Now()
	if now.Before(root.NotBefore) || !root.NotAfter.After(now.Add(7*24*time.Hour)) {
		return nil, errors.New("installation CA is not currently valid or expires within seven days; renew local trust explicitly")
	}
	serverPath := filepath.Join(dataDir, "server.pem")
	serverState, readErr := os.ReadFile(serverPath)
	if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
		return nil, fmt.Errorf("read server certificate: %w", readErr)
	}
	pair, parseErr := tls.X509KeyPair(serverState, serverState)
	if parseErr != nil || !usableServerCertificate(&pair, root, addresses, now) {
		serverState, err = createServerCertificate(root, rootKey, addresses, now)
		if err != nil {
			return nil, err
		}
		if err := writeCertificateState(serverPath, serverState, true); err != nil {
			return nil, fmt.Errorf("save server certificate: %w", err)
		}
		pair, err = tls.X509KeyPair(serverState, serverState)
		if err != nil {
			return nil, fmt.Errorf("load new server certificate: %w", err)
		}
	}
	if err := os.Chmod(serverPath, 0600); err != nil {
		return nil, fmt.Errorf("secure server certificate: %w", err)
	}
	// Always serve the leaf followed by the root, including when an old cache
	// contained only the leaf. Cache validation independently checks its issuer.
	pair.Certificate = [][]byte{pair.Certificate[0], root.Raw}
	pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(root.Raw)
	hexHash := strings.ToUpper(hex.EncodeToString(sum[:]))
	var fingerprint strings.Builder
	for i := 0; i < len(hexHash); i += 2 {
		if i > 0 {
			fingerprint.WriteByte(':')
		}
		fingerprint.WriteString(hexHash[i : i+2])
	}
	return &CertificateBundle{
		TLS:          pair,
		CACertPEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}),
		MobileConfig: certificateProfile(root, sum),
		Fingerprint:  fingerprint.String(),
		DisplayName:  root.Subject.CommonName,
	}, nil
}

func certificateAddresses(ips []net.IP) ([]net.IP, error) {
	unique := map[string]net.IP{"127.0.0.1": net.IPv4(127, 0, 0, 1).To4()}
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil || !(v4.IsPrivate() || v4.IsLoopback() || v4.IsLinkLocalUnicast()) {
			return nil, fmt.Errorf("certificate address must be private or local IPv4: %v", ip)
		}
		unique[v4.String()] = append(net.IP(nil), v4...)
	}
	names := make([]string, 0, len(unique))
	for name := range unique {
		names = append(names, name)
	}
	sort.Strings(names)
	addresses := make([]net.IP, 0, len(names))
	for _, name := range names {
		addresses = append(addresses, unique[name])
	}
	return addresses, nil
}

func certificateSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}

func createInstallationCA() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate installation key: %w", err)
	}
	serial, err := certificateSerial()
	if err != nil {
		return nil, err
	}
	var identity [8]byte
	if _, err := rand.Read(identity[:]); err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "FastikDrop Local " + hex.EncodeToString(identity[:])},
		NotBefore:    now.Add(-5 * time.Minute), NotAfter: now.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create installation CA: %w", err)
	}
	return certificateState(der, key)
}

func createServerCertificate(root *x509.Certificate, rootKey *ecdsa.PrivateKey, ips []net.IP, now time.Time) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := certificateSerial()
	if err != nil {
		return nil, err
	}
	notBefore := now.Add(-5 * time.Minute)
	notAfter := notBefore.Add(365 * 24 * time.Hour)
	if root.NotAfter.Before(notAfter) {
		notAfter = root.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "FastikDrop"},
		NotBefore: notBefore, NotAfter: notAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"}, IPAddresses: ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, &key.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("create server certificate: %w", err)
	}
	return certificateState(der, key)
}

func usableServerCertificate(pair *tls.Certificate, root *x509.Certificate, ips []net.IP, now time.Time) bool {
	if len(pair.Certificate) == 0 {
		return false
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA || !leaf.NotAfter.After(now.Add(7*24*time.Hour)) || leaf.NotAfter.Sub(leaf.NotBefore) > 365*24*time.Hour {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "localhost", CurrentTime: now}); err != nil {
		return false
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "localhost" || len(leaf.IPAddresses) != len(ips) {
		return false
	}
	for _, ip := range ips {
		if err := leaf.VerifyHostname(ip.String()); err != nil {
			return false
		}
	}
	return true
}

func certificateState(der []byte, key *ecdsa.PrivateKey) ([]byte, error) {
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	state := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(state, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...), nil
}

// Certificate and key share one atomic file, preventing mismatched pairs after
// interrupted writes. A new CA uses exclusive publication so races cannot
// overwrite a trust identity another process has already started using.
func writeCertificateState(path string, state []byte, replace bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".certificate-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(state); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if replace {
		return os.Rename(f.Name(), path)
	}
	return publishNoReplace(f.Name(), path)
}

func certificateProfile(root *x509.Certificate, digest [32]byte) []byte {
	// IDs derive from the public certificate, so reinstalling the same profile
	// refers to the same payload and never depends on secret installation data.
	uuid := func(b []byte) string {
		h := strings.ToUpper(hex.EncodeToString(b))
		return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	}
	escape := func(s string) string { var out bytes.Buffer; _ = xml.EscapeText(&out, []byte(s)); return out.String() }
	name := escape(root.Subject.CommonName)
	identifier := "local.fastikdrop.ca." + hex.EncodeToString(digest[:8])
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>%s</string>
<key>PayloadUUID</key><string>%s</string>
<key>PayloadDisplayName</key><string>%s</string>
<key>PayloadDescription</key><string>Необязательный сертификат вашего компьютера FastikDrop. Перед установкой сверьте отпечаток SHA256. Полное доверие включается вручную в настройках доверия сертификатам.</string>
<key>PayloadRemovalDisallowed</key><false/>
<key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.apple.security.root</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadIdentifier</key><string>%s.root</string>
<key>PayloadUUID</key><string>%s</string>
<key>PayloadDisplayName</key><string>%s</string>
<key>PayloadCertificateFileName</key><string>FastikDrop-CA.cer</string>
<key>PayloadContent</key><data>%s</data>
</dict></array></dict></plist>
`, identifier, uuid(digest[:16]), name, identifier, uuid(digest[16:]), name, base64.StdEncoding.EncodeToString(root.Raw)))
}
