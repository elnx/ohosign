package hapsigntool

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

// GenerateAppCertOptions mirrors hap-sign-tool's generate-app-cert arguments.
type GenerateAppCertOptions struct {
	KeyAlias       string
	KeyPwd         string
	SignAlg        string
	Issuer         string
	IssuerKeyAlias string
	IssuerKeyPwd   string
	Subject        string
	KeystoreFile   string
	KeystorePwd    string
	RootCaCertFile string
	SubCaCertFile  string
	ValidityDays   int
	OutForm        string
	OutFile        string
	IsProfileCert  bool
}

// GenerateAppCert issues an application (or profile) certificate using an
// issuer key from the keystore, matching hap-sign-tool's generate-app-cert.
func GenerateAppCert(o GenerateAppCertOptions) error {
	ks, err := OpenKeyStore(o.KeystoreFile, o.KeystorePwd)
	if err != nil {
		return err
	}
	subjectKey, err := ks.Signer(o.KeyAlias, o.KeyPwd)
	if err != nil {
		return err
	}
	issuerKey, err := ks.Signer(o.IssuerKeyAlias, o.IssuerKeyPwd)
	if err != nil {
		return err
	}
	subCa, err := ParseCertFile(o.SubCaCertFile)
	if err != nil {
		return err
	}
	rootCa, err := ParseCertFile(o.RootCaCertFile)
	if err != nil {
		return err
	}
	issuerCert := subCa[0]
	if !publicKeysEqual(issuerCert.PublicKey, issuerKey.Public()) {
		return fmt.Errorf("issuer certificate does not match issuer key")
	}
	subject, err := parseSubject(o.Subject)
	if err != nil {
		return err
	}
	days := o.ValidityDays
	if days <= 0 {
		days = 3650
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return err
	}
	eku := x509.ExtKeyUsageCodeSigning
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().AddDate(0, 0, days),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{eku},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, subjectKey.Public(), issuerKey)
	if err != nil {
		return err
	}
	var out []byte
	add := func(der []byte) error {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		return nil
	}
	if err := add(der); err != nil {
		return err
	}
	if o.OutForm == "" || o.OutForm == "certChain" {
		for _, c := range subCa {
			if err := add(c.Raw); err != nil {
				return err
			}
		}
		for _, c := range rootCa {
			if err := add(c.Raw); err != nil {
				return err
			}
		}
	}
	return os.WriteFile(o.OutFile, out, 0o644)
}

func parseSubject(s string) (pkix.Name, error) {
	var name pkix.Name
	for part := range strings.SplitSeq(s, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			return name, fmt.Errorf("invalid subject component %q", part)
		}
		v := strings.TrimSpace(kv[1])
		switch strings.ToUpper(strings.TrimSpace(kv[0])) {
		case "C":
			name.Country = []string{v}
		case "O":
			name.Organization = []string{v}
		case "OU":
			name.OrganizationalUnit = []string{v}
		case "CN":
			name.CommonName = v
		case "L":
			name.Locality = []string{v}
		case "ST":
			name.Province = []string{v}
		default:
			return name, fmt.Errorf("unsupported subject attribute %q", kv[0])
		}
	}
	return name, nil
}
