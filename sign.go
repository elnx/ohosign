package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	signtool "github.com/ohosign/ohosign-go/hapsigntool"
)

const (
	keyAliasApp  = "oh-app-key"
	keystoreFile = "OpenHarmony.p12"
	keystorePwd  = "123456"
	keyPwd       = "123456"
	signAlg      = "SHA256withECDSA"
)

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
