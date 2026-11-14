package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	signtool "github.com/ohosign/ohosign-go/hapsigntool"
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

	return signtool.SignProfile(signtool.SignProfileOptions{
		Mode:            "localSign",
		KeyAlias:        keyAlias,
		KeyPwd:          keyPwd,
		ProfileCertFile: certPath,
		InFile:          profilePath,
		OutFile:         outputPath,
		SignAlg:         signAlg,
		KeystoreFile:    keystorePath,
		KeystorePwd:     keystorePwd,
	})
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

	err = signtool.SignApp(signtool.SignAppOptions{
		Mode:              "localSign",
		KeyAlias:          keyAliasApp,
		KeyPwd:            keyPwd,
		AppCertFile:       appCertPath,
		ProfileFile:       signedProfilePath,
		InFile:            hapPath,
		OutFile:           outputPath,
		SignAlg:           signAlg,
		KeystoreFile:      keystorePath,
		KeystorePwd:       keystorePwd,
		SignCode:          true,
		PermSign:          true,
		CompatibleVersion: 9,
	})
	if err != nil {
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

	cwd, _ := os.Getwd()
	outFile := filepath.Join(cwd, "oh_app.cer")

	if err := signtool.GenerateAppCert(signtool.GenerateAppCertOptions{
		KeyAlias:       keyAliasApp,
		KeyPwd:         keyPwd,
		SignAlg:        signAlg,
		Issuer:         "C=CN,O=OpenHarmony,OU=OpenHarmony Team,CN=OpenHarmony Application CA",
		IssuerKeyAlias: "openharmony application ca",
		IssuerKeyPwd:   keystorePwd,
		Subject:        "C=CN,O=OpenHarmony,OU=OpenHarmony Team,CN=OpenHarmony Application Release",
		KeystoreFile:   keystorePath,
		KeystorePwd:    keystorePwd,
		RootCaCertFile: rootCaPath,
		SubCaCertFile:  subCaPath,
		ValidityDays:   1825,
		OutForm:        "certChain",
		OutFile:        outFile,
	}); err != nil {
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
