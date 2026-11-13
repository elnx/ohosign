package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

const (
	keyAliasApp            = "oh-app-key"
	keyAliasProfileDebug   = "openharmony application profile debug"
	keyAliasProfileRelease = "openharmony application profile release"
	keystoreFile           = "OpenHarmony.p12"
	keystorePwd            = "123456"
	keyPwd                 = "123456"
	signAlg                = "SHA256withECDSA"
)

func signProfile(profilePath string, outputPath string) error {
	data, err := os.ReadFile(profilePath)
	if err != nil {
		return fmt.Errorf("failed to read profile: %w", err)
	}

	var profile Profile
	if err := json.Unmarshal(data, &profile); err != nil {
		return fmt.Errorf("failed to parse profile: %w", err)
	}

	var keyAlias, certFile string
	switch profile.Type {
	case "debug":
		keyAlias = keyAliasProfileDebug
		certFile = "OpenHarmonyProfileDebug.pem"
	case "release":
		keyAlias = keyAliasProfileRelease
		certFile = "OpenHarmonyProfileRelease.pem"
	default:
		return fmt.Errorf("unsupported profile type: %s", profile.Type)
	}

	keystorePath, err := ExtractResource(keystoreFile)
	if err != nil {
		return err
	}
	certPath, err := ExtractResource(certFile)
	if err != nil {
		return err
	}

	jarPath, err := ExtractResource("hap-sign-tool.jar")
	if err != nil {
		return err
	}

	if err := runJava(jarPath,
		"sign-profile",
		"-mode", "localSign",
		"-keyAlias", keyAlias,
		"-profileCertFile", certPath,
		"-inFile", profilePath,
		"-signAlg", signAlg,
		"-keystoreFile", keystorePath,
		"-keystorePwd", keystorePwd,
		"-keyPwd", keyPwd,
		"-outFile", outputPath,
	); err != nil {
		return fmt.Errorf("sign-profile failed: %w", err)
	}

	return nil
}

func signApp(hapPath string, signedProfilePath string, outputPath string) error {
	keystorePath, err := ExtractResource(keystoreFile)
	if err != nil {
		return err
	}
	appCertPath, err := ExtractResource("oh_app.cer")
	if err != nil {
		return err
	}

	jarPath, err := ExtractResource("hap-sign-tool.jar")
	if err != nil {
		return err
	}

	if err := runJava(jarPath,
		"sign-app",
		"-mode", "localSign",
		"-keyAlias", keyAliasApp,
		"-appCertFile", appCertPath,
		"-profileFile", signedProfilePath,
		"-inFile", hapPath,
		"-signAlg", signAlg,
		"-keystoreFile", keystorePath,
		"-keystorePwd", keystorePwd,
		"-keyPwd", keyPwd,
		"-outFile", outputPath,
		"-signCode", "1",
	); err != nil {
		return fmt.Errorf("sign-app failed: %w", err)
	}

	return nil
}

func updateCertificate() error {
	keystorePath, err := ExtractResource(keystoreFile)
	if err != nil {
		return err
	}
	rootCaPath, err := ExtractResource("root_ca.cer")
	if err != nil {
		return err
	}
	subCaPath, err := ExtractResource("sub_ca.cer")
	if err != nil {
		return err
	}

	jarPath, err := ExtractResource("hap-sign-tool.jar")
	if err != nil {
		return err
	}

	outFile := ""
	cwd, _ := os.Getwd()
	outFile = filepath.Join(cwd, "oh_app.cer")

	if err := runJava(jarPath,
		"generate-app-cert",
		"-keyAlias", keyAliasApp,
		"-signAlg", signAlg,
		"-issuer", "C=CN,O=OpenHarmony,OU=OpenHarmony Team,CN=OpenHarmony Application CA",
		"-issuerKeyAlias", "openharmony application ca",
		"-subject", "C=CN,O=OpenHarmony,OU=OpenHarmony Team,CN=OpenHarmony Application Release",
		"-keystoreFile", keystorePath,
		"-rootCaCertFile", rootCaPath,
		"-subCaCertFile", subCaPath,
		"-validity", "1825",
		"-keyPwd", keyPwd,
		"-issuerKeyPwd", keystorePwd,
		"-keystorePwd", keystorePwd,
		"-outForm", "certChain",
		"-outFile", outFile,
	); err != nil {
		return fmt.Errorf("generate-app-cert failed: %w", err)
	}

	fmt.Printf("Certificate generated: %s\n", outFile)
	return nil
}

func updatePermissionDefinitions() error {
	defs, err := loadPermDefs()
	if err != nil {
		return err
	}

	data, err := json.MarshalIndent(defs.DefinePermissions, "", "    ")
	if err != nil {
		return fmt.Errorf("failed to marshal permissions: %w", err)
	}

	cwd, _ := os.Getwd()
	outPath := filepath.Join(cwd, "permission_definitions.json")

	if err := os.WriteFile(outPath, data, 0644); err != nil {
		return fmt.Errorf("failed to write permission definitions: %w", err)
	}

	fmt.Printf("Permission definitions updated: %s\n", outPath)
	return nil
}
