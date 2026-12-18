package qryptex

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
)

// KeyTypes are the key types GenerateKey makes, as the PKI names them.
var KeyTypes = []string{"EC_P256", "EC_P384", "RSA_2048", "RSA_3072", "RSA_4096", "ED25519", "ML_DSA_44", "ML_DSA_65", "ML_DSA_87"}

// GenerateKey makes a private key on this machine. It never leaves it unless you send it.
func GenerateKey(keyType string) (crypto.Signer, error) {
	switch strings.ToUpper(strings.ReplaceAll(keyType, "-", "_")) {
	case "EC_P256", "":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "EC_P384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "RSA_2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "RSA_3072":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "RSA_4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	case "ED25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case "ML_DSA_44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "ML_DSA_65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "ML_DSA_87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, fmt.Errorf("qryptex: unknown key type %q (one of %s)", keyType, strings.Join(KeyTypes, ", "))
}

// CreateCSR makes a PEM CSR for commonName, signed by key. sans may be DNS names,
// IP addresses or email addresses; they are sorted into the right fields.
func CreateCSR(key crypto.Signer, commonName string, sans []string) (string, error) {
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: commonName}}
	for _, s := range sans {
		switch {
		case net.ParseIP(s) != nil:
			tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(s))
		case strings.Contains(s, "@"):
			tmpl.EmailAddresses = append(tmpl.EmailAddresses, s)
		default:
			tmpl.DNSNames = append(tmpl.DNSNames, s)
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// MarshalKey encodes a private key as PKCS#8 PEM.
func MarshalKey(key crypto.Signer) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// ParseKey reads a PKCS#8 PEM private key, such as one MarshalKey wrote.
func ParseKey(pemText string) (crypto.Signer, error) {
	b, _ := pem.Decode([]byte(pemText))
	if b == nil {
		return nil, fmt.Errorf("qryptex: no PEM block in the key")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("qryptex: that key cannot sign")
	}
	return s, nil
}
