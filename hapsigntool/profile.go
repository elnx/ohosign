package hapsigntool

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
)

// SignProfileOptions mirrors hap-sign-tool's sign-profile arguments.
type SignProfileOptions struct {
	Mode            string // localSign (remoteSign is not supported by the pure-Go library)
	KeyAlias        string
	KeyPwd          string
	ProfileCertFile string
	InFile          string
	OutFile         string
	SignAlg         string
	KeystoreFile    string
	KeystorePwd     string
}

// SignProfile signs a provision profile JSON and writes a PKCS#7 .p7b.
func SignProfile(o SignProfileOptions) error {
	if o.Mode != "" && o.Mode != "localSign" {
		return fmt.Errorf("unsupported mode %q (only localSign is available)", o.Mode)
	}
	content, err := os.ReadFile(o.InFile)
	if err != nil {
		return err
	}
	certs, err := ParseCertFile(o.ProfileCertFile)
	if err != nil {
		return err
	}
	ks, err := OpenKeyStore(o.KeystoreFile, o.KeystorePwd)
	if err != nil {
		return err
	}
	key, err := ks.Signer(o.KeyAlias, o.KeyPwd)
	if err != nil {
		return err
	}
	p7b, err := SignProfileData(content, certs, key, o.SignAlg)
	if err != nil {
		return err
	}
	return os.WriteFile(o.OutFile, p7b, 0o644)
}

// SignProfileData signs raw profile JSON bytes.
func SignProfileData(content []byte, certs []*x509.Certificate, key crypto.Signer, signAlg string) ([]byte, error) {
	p7b, err := signCMS(content, certs, key, signAlg)
	if err != nil {
		return nil, err
	}
	// Match the upstream tool: verify what we just produced before writing it.
	p7, err := verifyCMS(p7b, nil)
	if err != nil {
		return nil, fmt.Errorf("generated profile signature does not verify: %w", err)
	}
	if !bytes.Equal(p7.Content, content) {
		return nil, fmt.Errorf("generated profile signature content mismatch")
	}
	return p7b, nil
}

// ProfileVerifyResult is returned by VerifyProfileData.
type ProfileVerifyResult struct {
	Content      []byte
	Certificates []*x509.Certificate
	Signers      int
}

// VerifyProfileData verifies a signed profile. Certificates embedded in the
// PKCS#7 are checked for issuer linkage and validity at the signing time.
func VerifyProfileData(p7b []byte) (*ProfileVerifyResult, error) {
	p7, err := verifyCMS(p7b, nil)
	if err != nil {
		return nil, err
	}
	if len(p7.Certificates) == 0 {
		return nil, fmt.Errorf("profile has no certificates")
	}
	leaf, err := NormalizeChain(p7.Certificates, nil)
	if err != nil {
		return nil, err
	}
	if err := verifyChainSignatures(leaf); err != nil {
		return nil, err
	}
	var probe map[string]any
	if err := json.Unmarshal(p7.Content, &probe); err != nil {
		return nil, fmt.Errorf("profile content is not JSON: %w", err)
	}
	return &ProfileVerifyResult{Content: p7.Content, Certificates: leaf, Signers: len(p7.Signers)}, nil
}

// VerifyProfileFile verifies a .p7b profile.
func VerifyProfileFile(path string) (*ProfileVerifyResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return VerifyProfileData(data)
}

func verifyChainSignatures(chain []*x509.Certificate) error {
	for i := 0; i+1 < len(chain); i++ {
		if err := chain[i].CheckSignatureFrom(chain[i+1]); err != nil {
			return fmt.Errorf("certificate %d is not signed by %d: %w", i, i+1, err)
		}
	}
	return nil
}
