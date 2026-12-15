package panel

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type CertInfo struct {
	Configured  bool     `json:"configured"`
	CertFile    string   `json:"certFile"`
	KeyFile     string   `json:"keyFile"`
	Subject     string   `json:"subject,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	SANs        []string `json:"sans,omitempty"`
	NotBefore   int64    `json:"notBefore,omitempty"`
	NotAfter    int64    `json:"notAfter,omitempty"`
	DaysLeft    int      `json:"daysLeft,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Error       string   `json:"error,omitempty"`
}

func InspectCert(certPath, keyPath string) CertInfo {
	info := CertInfo{CertFile: certPath, KeyFile: keyPath}
	if strings.TrimSpace(certPath) == "" {
		return info
	}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		info.Error = "invalid PEM certificate"
		return info
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	sum := sha256.Sum256(cert.Raw)
	var sans []string
	sans = append(sans, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}
	info.Configured = true
	info.Subject = cert.Subject.CommonName
	info.Issuer = cert.Issuer.CommonName
	info.SANs = sans
	info.NotBefore = cert.NotBefore.Unix()
	info.NotAfter = cert.NotAfter.Unix()
	info.DaysLeft = int(time.Until(cert.NotAfter).Hours() / 24)
	info.Fingerprint = strings.ToUpper(hex.EncodeToString(sum[:8]))
	return info
}

// GenerateSelfSignedCert создаёт ECDSA P-256 X.509 сертификат с SAN для указанных доменов/IP.
func GenerateSelfSignedCert(hosts []string, certPath, keyPath string, validDays int) (CertInfo, error) {
	if validDays <= 0 || validDays > 3650 {
		validDays = 365
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CertInfo{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return CertInfo{}, err
	}

	cn := "vsm-edge"
	var dnsNames []string
	var ips []net.IP
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if hostOnly, _, err := net.SplitHostPort(h); err == nil {
			h = hostOnly
		}
		if cn == "vsm-edge" {
			cn = h
		}
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			dnsNames = append(dnsNames, h)
		}
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		dnsNames = append(dnsNames, "localhost")
		ips = append(ips, net.ParseIP("127.0.0.1"))
	}

	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"VSM Edge"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return CertInfo{}, err
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return CertInfo{}, err
	}

	if dir := filepath.Dir(certPath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}
	if dir := filepath.Dir(keyPath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return CertInfo{}, fmt.Errorf("write cert: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return CertInfo{}, fmt.Errorf("write key: %w", err)
	}
	return InspectCert(certPath, keyPath), nil
}
