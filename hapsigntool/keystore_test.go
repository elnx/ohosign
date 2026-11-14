package hapsigntool

import (
	"crypto/x509"
	"path/filepath"
	"testing"
)

func TestOpenKeyStore(t *testing.T) {
	ks, err := OpenKeyStore(filepath.Join("..", "resources", "keystore.p12"), "123456")
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"open_app", "open_profile", "open_root", "open_ca"} {
		signer, err := ks.Signer(alias, "123456")
		if err != nil {
			t.Fatalf("alias %s: %v", alias, err)
		}
		chain := ks.Chain(alias)
		if len(chain) == 0 {
			t.Fatalf("alias %s: no certificate", alias)
		}
		leafPub, err := x509.MarshalPKIXPublicKey(chain[0].PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		keyPub, err := x509.MarshalPKIXPublicKey(signer.Public())
		if err != nil {
			t.Fatal(err)
		}
		if string(leafPub) != string(keyPub) {
			t.Fatalf("alias %s: leaf certificate does not match private key", alias)
		}
	}
}

func TestOpenKeyStorePBES2(t *testing.T) {
	ks, err := OpenKeyStore(filepath.Join("..", "resources", "OpenHarmony.p12"), "123456")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Signer("oh-app-key", "123456"); err != nil {
		t.Fatalf("oh-app-key: %v", err)
	}
	if _, err := ks.Signer("openharmony application profile release", "123456"); err != nil {
		t.Fatalf("profile release: %v", err)
	}
}
