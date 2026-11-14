package hapsigntool

import (
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	pkcs7 "go.mozilla.org/pkcs7"
)

var (
	oidDigestSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidDigestSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidDigestSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

// ParseCertFile reads one or more PEM certificates. It accepts the chain
// order used by the OpenHarmony SDK (root, CA, leaf) as well as leaf-first.
func ParseCertFile(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate in %s: %w", path, err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s: no PEM certificate found", path)
	}
	return certs, nil
}

// NormalizeChain returns a leaf-first chain. The leaf is selected by matching
// pub, or, when pub is nil, as the certificate that is not the issuer of any
// other certificate in the list.
func NormalizeChain(certs []*x509.Certificate, pub crypto.PublicKey) ([]*x509.Certificate, error) {
	if len(certs) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	leaf := -1
	if pub != nil {
		for i, cert := range certs {
			if publicKeysEqual(cert.PublicKey, pub) {
				leaf = i
				break
			}
		}
	}
	if leaf < 0 {
		for i, cert := range certs {
			issuerOfOther := false
			for j, other := range certs {
				if i != j && string(other.RawIssuer) == string(cert.RawSubject) {
					issuerOfOther = true
					break
				}
			}
			if !issuerOfOther {
				leaf = i
				break
			}
		}
	}
	if leaf < 0 {
		return nil, errors.New("cannot determine leaf certificate")
	}
	chain := []*x509.Certificate{certs[leaf]}
	used := map[int]bool{leaf: true}
	for {
		last := chain[len(chain)-1]
		if string(last.RawIssuer) == string(last.RawSubject) {
			break
		}
		found := false
		for i, cert := range certs {
			if used[i] {
				continue
			}
			if string(cert.RawSubject) == string(last.RawIssuer) {
				chain = append(chain, cert)
				used[i] = true
				found = true
				break
			}
		}
		if !found {
			break
		}
	}
	return chain, nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	ader, err1 := x509.MarshalPKIXPublicKey(a)
	bder, err2 := x509.MarshalPKIXPublicKey(b)
	return err1 == nil && err2 == nil && string(ader) == string(bder)
}

func digestOIDForSignAlg(alg string) (asn1.ObjectIdentifier, crypto.Hash, error) {
	switch alg {
	case "SHA256withECDSA", "SHA256withRSA", "SHA256withRSAANDMGF1":
		return oidDigestSHA256, crypto.SHA256, nil
	case "SHA384withECDSA", "SHA384withRSA", "SHA384withRSAANDMGF1":
		return oidDigestSHA384, crypto.SHA384, nil
	case "SHA512withECDSA", "SHA512withRSA", "SHA512withRSAANDMGF1":
		return oidDigestSHA512, crypto.SHA512, nil
	default:
		return nil, 0, fmt.Errorf("unsupported signature algorithm %q", alg)
	}
}

func signCMS(content []byte, chain []*x509.Certificate, key crypto.Signer, signAlg string) ([]byte, error) {
	oid, _, err := digestOIDForSignAlg(signAlg)
	if err != nil {
		return nil, err
	}
	normalized, err := NormalizeChain(chain, key.Public())
	if err != nil {
		return nil, err
	}
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, err
	}
	sd.SetDigestAlgorithm(oid)
	if err := sd.AddSignerChain(normalized[0], key, normalized[1:], pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	return sd.Finish()
}

func parseCMS(data []byte) (*pkcs7.PKCS7, error) {
	p7, err := pkcs7.Parse(data)
	if err != nil {
		return nil, err
	}
	if len(p7.Signers) == 0 {
		return nil, errors.New("PKCS#7 has no signers")
	}
	return p7, nil
}

// verifyCMS verifies the signature and, when roots is non-nil, the signer
// certificate chain at the signing time.
func verifyCMS(data []byte, roots *x509.CertPool) (*pkcs7.PKCS7, error) {
	p7, err := parseCMS(data)
	if err != nil {
		return nil, err
	}
	if roots != nil {
		if err := p7.VerifyWithChain(roots); err != nil {
			return nil, err
		}
	} else if err := p7.Verify(); err != nil {
		return nil, err
	}
	return p7, nil
}

func digestBytes(content []byte, h crypto.Hash) []byte {
	var sum []byte
	switch h {
	case crypto.SHA256:
		s := sha256.Sum256(content)
		sum = s[:]
	case crypto.SHA384:
		s := sha512.Sum384(content)
		sum = s[:]
	case crypto.SHA512:
		s := sha512.Sum512(content)
		sum = s[:]
	}
	return sum
}
