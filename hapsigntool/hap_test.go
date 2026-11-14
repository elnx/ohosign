package hapsigntool

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func testProfile(t *testing.T) []byte {
	t.Helper()
	certs, err := ParseCertFile(filepath.Join("..", "resources", "open_app.cer"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := NormalizeChain(certs, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := json.Marshal(map[string]any{
		"type": "release",
		"bundle-info": map[string]any{
			"bundle-name":              "com.example.test",
			"apl":                      "normal",
			"distribution-certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf[0].Raw})),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSignHapJavaVerify(t *testing.T) {
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not available")
	}
	jar := filepath.Join("..", "resources", "hap-sign-tool.jar")
	dir := t.TempDir()
	profileIn := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(profileIn, testProfile(t), 0o644); err != nil {
		t.Fatal(err)
	}
	profileP7b := filepath.Join(dir, "profile.p7b")
	if err := SignProfile(SignProfileOptions{
		Mode:            "localSign",
		KeyAlias:        "openharmony application profile release",
		KeyPwd:          "123456",
		ProfileCertFile: filepath.Join("..", "resources", "OpenHarmonyProfileRelease.pem"),
		InFile:          profileIn,
		OutFile:         profileP7b,
		SignAlg:         "SHA256withECDSA",
		KeystoreFile:    filepath.Join("..", "resources", "OpenHarmony.p12"),
		KeystorePwd:     "123456",
	}); err != nil {
		t.Fatal(err)
	}
	for _, signCode := range []bool{false, true} {
		out := filepath.Join(dir, "signed.hap")
		if err := SignApp(SignAppOptions{
			Mode:         "localSign",
			KeyAlias:     "open_app",
			KeyPwd:       "123456",
			AppCertFile:  filepath.Join("..", "resources", "open_app.cer"),
			ProfileFile:  profileP7b,
			InFile:       filepath.Join("..", "zxc.hap"),
			OutFile:      out,
			SignAlg:      "SHA256withECDSA",
			KeystoreFile: filepath.Join("..", "resources", "keystore.p12"),
			KeystorePwd:  "123456",
			SignCode:     signCode,
			PermSign:     signCode,
		}); err != nil {
			t.Fatalf("signCode=%v: %v", signCode, err)
		}
		cmd := exec.Command(java, "-jar", jar, "verify-app",
			"-inFile", out,
			"-outCertChain", filepath.Join(dir, "cert.cer"),
			"-outProfile", filepath.Join(dir, "profile-out.p7b"))
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("java verify-app signCode=%v: %v\n%s", signCode, err, output)
		}
		if _, err := VerifyAppFile(out); err != nil {
			t.Fatalf("go verify-app signCode=%v: %v", signCode, err)
		}
	}

	// Java signs the same input; Go must verify it.
	javaSigned := filepath.Join(dir, "java-signed.hap")
	cmd := exec.Command(java, "-jar", jar, "sign-app",
		"-mode", "localSign",
		"-keyAlias", "open_app",
		"-keyPwd", "123456",
		"-appCertFile", filepath.Join("..", "resources", "open_app.cer"),
		"-profileFile", profileP7b,
		"-inFile", filepath.Join("..", "zxc.hap"),
		"-signAlg", "SHA256withECDSA",
		"-keystoreFile", filepath.Join("..", "resources", "keystore.p12"),
		"-keystorePwd", "123456",
		"-outFile", javaSigned,
		"-signCode", "1",
		"-compatibleVersion", "9")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("java sign-app: %v\n%s", err, output)
	}
	if _, err := VerifyAppFile(javaSigned); err != nil {
		t.Fatalf("go verify java-signed: %v", err)
	}

	// ZIP layout (entry order and offsets) and the page bitmap must match.
	goSigned := filepath.Join(dir, "signed.hap")
	if err := SignApp(SignAppOptions{
		Mode:         "localSign",
		KeyAlias:     "open_app",
		KeyPwd:       "123456",
		AppCertFile:  filepath.Join("..", "resources", "open_app.cer"),
		ProfileFile:  profileP7b,
		InFile:       filepath.Join("..", "zxc.hap"),
		OutFile:      goSigned,
		SignAlg:      "SHA256withECDSA",
		KeystoreFile: filepath.Join("..", "resources", "keystore.p12"),
		KeystorePwd:  "123456",
		SignCode:     true,
	}); err != nil {
		t.Fatal(err)
	}
	javaLayout := zipLayout(t, javaSigned)
	goLayout := zipLayout(t, goSigned)
	if len(javaLayout) != len(goLayout) {
		t.Fatalf("zip entry count: java=%d go=%d", len(javaLayout), len(goLayout))
	}
	for i := range javaLayout {
		if javaLayout[i] != goLayout[i] {
			t.Fatalf("zip layout mismatch at %d: java=%v go=%v", i, javaLayout[i], goLayout[i])
		}
	}
	javaBitmap := entryBytes(t, javaSigned, ".pages.info")
	goBitmap := entryBytes(t, goSigned, ".pages.info")
	if !bytes.Equal(javaBitmap, goBitmap) {
		t.Fatal(".pages.info differs from Java output")
	}
}

type zipEntryLayout struct {
	name   string
	offset uint64
}

func zipLayout(t *testing.T, path string) []zipEntryLayout {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var out []zipEntryLayout
	for _, f := range zr.File {
		off, err := f.DataOffset()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, zipEntryLayout{name: f.Name, offset: uint64(off)})
	}
	return out
}

func entryBytes(t *testing.T, path, name string) []byte {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	t.Fatalf("%s not found in %s", name, path)
	return nil
}
