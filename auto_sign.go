package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type AutoSignConfig struct {
	KeystoreFile  string
	KeystorePwd   string
	AppKeyAlias   string
	AppKeyPwd     string
	AppCertFile   string
	AppSignAlg    string
	ProfileKeyAlias string
	ProfileKeyPwd   string
	ProfileCertFile string
	ProfileSignAlg  string
}

func DefaultAutoSignConfig() AutoSignConfig {
	return AutoSignConfig{
		KeystoreFile:    "keystore.p12",
		KeystorePwd:     "123456",
		AppKeyAlias:     "open_app",
		AppKeyPwd:       "123456",
		AppCertFile:     "open_app.cer",
		AppSignAlg:      "SHA256withECDSA",
		ProfileKeyAlias: "open_profile",
		ProfileKeyPwd:   "123456",
		ProfileCertFile: "open_profile.cer",
		ProfileSignAlg:  "SHA384withECDSA",
	}
}

func AutoSignHap(hapPath string, outputPath string, cfg AutoSignConfig, keepTemp bool) error {
	if _, err := os.Stat(hapPath); os.IsNotExist(err) {
		return fmt.Errorf("HAP file not found: %s", hapPath)
	}

	absHapPath, _ := filepath.Abs(hapPath)
	workDir := filepath.Dir(absHapPath)
	baseName := filepath.Base(absHapPath)
	ext := filepath.Ext(baseName)
	nameWithoutExt := baseName[:len(baseName)-len(ext)]

	fmt.Printf("[1/5] Extracting permissions from %s\n", baseName)
	bundleName, perms, err := fetchBundleNameAndPermissions(absHapPath, "")
	if err != nil {
		return fmt.Errorf("failed to extract permissions: %w", err)
	}
	fmt.Printf("  Bundle name: %s\n", bundleName)
	fmt.Printf("  Found %d permissions\n", len(perms))

	fmt.Println("[2/5] Generating profile.json")
	profilePath := filepath.Join(workDir, nameWithoutExt+"-profile.json")
	if err := generateProfile(profilePath, bundleName, perms); err != nil {
		return fmt.Errorf("failed to generate profile: %w", err)
	}

	fmt.Println("[3/5] Signing profile → .p7b")
	p7bPath := filepath.Join(workDir, nameWithoutExt+"-profile.p7b")
	if err := signProfileWithConfig(profilePath, p7bPath, cfg); err != nil {
		return fmt.Errorf("failed to sign profile: %w", err)
	}

	fmt.Println("[4/5] Signing HAP")
	if outputPath == "" {
		outputPath = filepath.Join(workDir, nameWithoutExt+"-signed.hap")
	}
	if err := signAppWithConfig(absHapPath, p7bPath, outputPath, cfg); err != nil {
		return fmt.Errorf("failed to sign HAP: %w", err)
	}

	fmt.Println("[5/5] Cleaning up temp files")
	if !keepTemp {
		os.Remove(profilePath)
		os.Remove(p7bPath)
	} else {
		fmt.Printf("  Kept: %s\n", profilePath)
		fmt.Printf("  Kept: %s\n", p7bPath)
	}

	fmt.Printf("\nDone! Signed HAP: %s\n", outputPath)
	return nil
}

func generateProfile(profilePath string, bundleName string, perms []string) error {
	appCertPath, err := ExtractResource("open_app.cer")
	if err != nil {
		return fmt.Errorf("open_app.cer not found: %w", err)
	}
	appCertData, err := os.ReadFile(appCertPath)
	if err != nil {
		return fmt.Errorf("failed to read open_app.cer: %w", err)
	}
	appCertStr := string(appCertData)
	appCertStr = strings.ReplaceAll(appCertStr, "\r\n", "\n")
	appCertStr = strings.TrimSpace(appCertStr) + "\n"

	profile := map[string]interface{}{
		"version-name": "2.0.0",
		"version-code": 2,
		"app-distribution-type": "os_integration",
		"uuid": generateUUID(),
		"validity": map[string]interface{}{
			"not-before": 1719488273,
			"not-after":  time.Now().AddDate(10, 0, 0).Unix(),
		},
		"type": "release",
		"bundle-info": map[string]interface{}{
			"developer-id": "1003091001.900086000000020185",
			"distribution-certificate": appCertStr,
			"bundle-name": bundleName,
			"apl": "normal",
			"app-feature": "hos_normal_app",
			"app-identifier": fmt.Sprintf("%d", time.Now().UnixNano()),
		},
		"baseapp-info": map[string]interface{}{
			"package-cert": "",
		},
		"permissions": map[string]interface{}{
			"restricted-permissions": []string{""},
		},
		"acls": map[string]interface{}{
			"allowed-acls": perms,
		},
		"issuer": "pki_internal",
	}

	data, err := json.MarshalIndent(profile, "", "    ")
	if err != nil {
		return fmt.Errorf("failed to marshal profile: %w", err)
	}

	return os.WriteFile(profilePath, data, 0644)
}

func generateUUID() string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		time.Now().Unix(),
		time.Now().UnixNano()%65536,
		time.Now().UnixNano()%65536,
		time.Now().UnixNano()%65536,
		time.Now().UnixNano())
}

func signProfileWithConfig(profilePath string, outputPath string, cfg AutoSignConfig) error {
	keystorePath, err := ExtractResource(cfg.KeystoreFile)
	if err != nil {
		return err
	}
	certPath, err := ExtractResource(cfg.ProfileCertFile)
	if err != nil {
		return err
	}

	jarPath, err := ExtractResource("hap-sign-tool.jar")
	if err != nil {
		return err
	}

	return runJava(jarPath,
		"sign-profile",
		"-mode", "localSign",
		"-keyAlias", cfg.ProfileKeyAlias,
		"-profileCertFile", certPath,
		"-inFile", profilePath,
		"-signAlg", cfg.ProfileSignAlg,
		"-keystoreFile", keystorePath,
		"-keystorePwd", cfg.KeystorePwd,
		"-keyPwd", cfg.ProfileKeyPwd,
		"-outFile", outputPath,
	)
}

func signAppWithConfig(hapPath string, signedProfilePath string, outputPath string, cfg AutoSignConfig) error {
	keystorePath, err := ExtractResource(cfg.KeystoreFile)
	if err != nil {
		return err
	}
	appCertPath, err := ExtractResource(cfg.AppCertFile)
	if err != nil {
		return err
	}

	jarPath, err := ExtractResource("hap-sign-tool.jar")
	if err != nil {
		return err
	}

	return runJava(jarPath,
		"sign-app",
		"-mode", "localSign",
		"-keystoreFile", keystorePath,
		"-keystorePwd", cfg.KeystorePwd,
		"-keyAlias", cfg.AppKeyAlias,
		"-keyPwd", cfg.AppKeyPwd,
		"-signAlg", cfg.AppSignAlg,
		"-profileFile", signedProfilePath,
		"-appCertFile", appCertPath,
		"-inFile", hapPath,
		"-outFile", outputPath,
	)
}
