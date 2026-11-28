// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Ironwatch contributors

package secrets

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"
)

// Distinguished names referenced by deploy/wazuh/config/wazuh_indexer/wazuh.indexer.yml.
const (
	certOrg       = "Ironwatch"
	certOU        = "Wazuh"
	certValidity  = 10 * 365 * 24 * time.Hour
	caCertFile    = "_init/ca.pem"
	caKeyFile     = "_init/ca.key"
	rsaKeyBits    = 2048
	clockSkewSafe = 5 * time.Minute
)

type leaf struct {
	cn       string
	dnsNames []string
	files    []string // consumer dirs receiving <name>.pem / <name>.key
	name     string
}

var leaves = []leaf{
	{cn: "wazuh.indexer", dnsNames: []string{"wazuh.indexer", "localhost"}, name: "indexer", files: []string{"wazuh-indexer"}},
	{cn: "admin", name: "admin", files: []string{"wazuh-indexer"}},
	{cn: "wazuh.dashboard", dnsNames: []string{"wazuh.dashboard", "localhost"}, name: "dashboard", files: []string{"wazuh-dashboard"}},
	{cn: "wazuh.manager", dnsNames: []string{"wazuh.manager"}, name: "filebeat", files: []string{"wazuh-manager"}},
	// Server certificate of the Wazuh manager API (port 55000). The core verifies it against the stack CA;
	// without it the API would present its own self-signed certificate (entrypoints/manager.sh installs it).
	{cn: "wazuh.manager", dnsNames: []string{"wazuh.manager", "localhost"}, name: "api", files: []string{"wazuh-manager"}},
}

// certificates creates a private CA and the TLS certificates of the Wazuh stack.
func (in *initializer) certificates() error {
	caCert, caKey, err := in.loadOrCreateCA()
	if err != nil {
		return err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})
	for _, d := range []string{"wazuh-manager", "wazuh-indexer", "wazuh-dashboard", "core"} {
		in.write(d+"/root-ca.pem", caPEM)
	}

	for _, l := range leaves {
		missing := false
		for _, d := range l.files {
			if _, err := os.Stat(in.path(d + "/" + l.name + ".pem")); errors.Is(err, os.ErrNotExist) {
				missing = true
			}
		}
		if !missing {
			continue
		}
		certPEM, keyPEM, err := issue(caCert, caKey, l)
		if err != nil {
			return fmt.Errorf("certificate %s: %w", l.name, err)
		}
		for _, d := range l.files {
			in.write(d+"/"+l.name+".pem", certPEM)
			in.write(d+"/"+l.name+".key", keyPEM)
		}
	}
	return in.err
}

func (in *initializer) loadOrCreateCA() (*x509.Certificate, *rsa.PrivateKey, error) {
	certPEM, certErr := os.ReadFile(in.path(caCertFile))
	keyPEM, keyErr := os.ReadFile(in.path(caKeyFile))
	if certErr == nil && keyErr == nil {
		return parseCA(certPEM, keyPEM)
	}

	key, err := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Ironwatch Internal CA", Organization: []string{certOrg}, OrganizationalUnit: []string{certOU}},
		NotBefore:             time.Now().Add(-clockSkewSafe),
		NotAfter:              time.Now().Add(certValidity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	in.write(caCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	in.write(caKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if in.err != nil {
		return nil, nil, in.err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func parseCA(certPEM, keyPEM []byte) (*x509.Certificate, *rsa.PrivateKey, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, nil, fmt.Errorf("invalid CA PEM files")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("CA key is not RSA")
	}
	return cert, key, nil
}

func issue(ca *x509.Certificate, caKey *rsa.PrivateKey, l leaf) (certPEM, keyPEM []byte, err error) {
	key, err := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: l.cn, Organization: []string{certOrg}, OrganizationalUnit: []string{certOU}},
		DNSNames:     l.dnsNames,
		NotBefore:    time.Now().Add(-clockSkewSafe),
		NotAfter:     time.Now().Add(certValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return n
}
