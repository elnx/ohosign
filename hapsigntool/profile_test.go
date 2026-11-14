package hapsigntool

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSignProfileAndJavaVerify(t *testing.T) {
	dir := t.TempDir()
	certs, err := ParseCertFile(filepath.Join("..", "resources", "open_app.cer"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := NormalizeChain(certs, nil)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := json.Marshal(map[string]any{
		"type": "release",
		"bundle-info": map[string]any{
			"bundle-name":              "com.example.test",
			"apl":                      "normal",
			"distribution-certificate": base64.StdEncoding.EncodeToString(leaf[0].Raw),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(dir, "profile.json")
	out := filepath.Join(dir, "profile.p7b")
	if err := os.WriteFile(in, profile, 0o644); err != nil {
		t.Fatal(err)
	}
	err = SignProfile(SignProfileOptions{
		Mode:            "localSign",
		KeyAlias:        "openharmony application profile release",
		KeyPwd:          "123456",
		ProfileCertFile: filepath.Join("..", "resources", "OpenHarmonyProfileRelease.pem"),
		InFile:          in,
		OutFile:         out,
		SignAlg:         "SHA256withECDSA",
		KeystoreFile:    filepath.Join("..", "resources", "OpenHarmony.p12"),
		KeystorePwd:     "123456",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyProfileFile(out); err != nil {
		t.Fatalf("go verify: %v", err)
	}
	java, err := exec.LookPath("java")
	if err != nil {
		t.Skip("java not available")
	}
	jar := filepath.Join("..", "resources", "hap-sign-tool.jar")
	if _, err := os.Stat(jar); err != nil {
		t.Skip("hap-sign-tool.jar not available")
	}
	verifyOut := filepath.Join(dir, "verify.json")
	cmd := exec.Command(java, "-jar", jar, "verify-profile", "-inFile", out, "-outFile", verifyOut)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("java verify-profile: %v\n%s", err, output)
	}

	// Reverse direction: Java signs, Go verifies.
	javaP7b := filepath.Join(dir, "java.p7b")
	cmd = exec.Command(java, "-jar", jar, "sign-profile",
		"-mode", "localSign",
		"-keyAlias", "openharmony application profile release",
		"-profileCertFile", filepath.Join("..", "resources", "OpenHarmonyProfileRelease.pem"),
		"-inFile", in,
		"-signAlg", "SHA256withECDSA",
		"-keystoreFile", filepath.Join("..", "resources", "OpenHarmony.p12"),
		"-keystorePwd", "123456",
		"-keyPwd", "123456",
		"-outFile", javaP7b)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("java sign-profile: %v\n%s", err, output)
	}
	if _, err := VerifyProfileFile(javaP7b); err != nil {
		t.Fatalf("go verify java p7b: %v", err)
	}
}
