package main

import (
	"crypto/sha256"

	"encoding/binary"
	"encoding/json"
	"fmt"
	signtool "github.com/ohosign/ohosign-go/hapsigntool"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const appIdentifierRange = 10000000000000000000

type AutoSignConfig struct {
	KeystoreFile    string
	KeystorePwd     string
	AppKeyAlias     string
	AppKeyPwd       string
	AppCertFile     string
	AppSignAlg      string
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

func AutoSignHap(hapPath string, outputPath string, cfg AutoSignConfig, keepTemp bool, appIdentifier string) error {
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

	appIdentifier = resolveAppIdentifier(absHapPath, bundleName, appIdentifier)
	fmt.Printf("  App identifier: %s\n", appIdentifier)

	fmt.Println("[2/5] Generating profile.json")
	profilePath := filepath.Join(workDir, nameWithoutExt+"-profile.json")
	if err := generateProfile(profilePath, bundleName, perms, appIdentifier, cfg.AppCertFile); err != nil {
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

func generateProfile(profilePath string, bundleName string, perms []string, appIdentifier string, appCertFile string) error {
	appCertStr, err := loadAppCertPEM(appCertFile)
	if err != nil {
		return err
	}

	profile := &Profile{
		Type: "release",
		BundleInfo: BundleInfo{
			DeveloperID:             "1003091001.900086000000020185",
			DistributionCertificate: appCertStr,
			BundleName:              bundleName,
			Apl:                     "normal",
			AppFeature:              "hos_normal_app",
			AppIdentifier:           appIdentifier,
		},
		AppDistributionType: "os_integration",
		Acls: Acls{
			AllowedAcls: perms,
		},
		Validity: Validity{
			NotBefore: 1719488273,
			NotAfter:  time.Now().AddDate(10, 0, 0).Unix(),
		},
	}

	// Only the auto workflow reads these; commands that sign caller-supplied
	// profiles leave the values untouched.
	if v := os.Getenv("OHOSIGN_APL"); v != "" {
		profile.BundleInfo.Apl = v
		profile.BundleInfo.AppFeature = appFeatureForApl(v)
	}
	if v := os.Getenv("OHOSIGN_APP_FEATURE"); v != "" {
		profile.BundleInfo.AppFeature = v
	}
	profile, err = AdjustProfile(profile, "", "", "", perms, nil, nil, "", "", "", "")
	if err != nil {
		return fmt.Errorf("failed to adjust profile: %w", err)
	}

	alignProfileAppCert(profile, appCertStr)

	profileMap := map[string]any{
		"version-name":          "2.0.0",
		"version-code":          2,
		"app-distribution-type": profile.AppDistributionType,
		"uuid":                  generateUUID(),
		"validity": map[string]any{
			"not-before": profile.Validity.NotBefore,
			"not-after":  profile.Validity.NotAfter,
		},
		"type":        profile.Type,
		"bundle-info": filterBundleInfo(profile.BundleInfo),
		"baseapp-info": map[string]any{
			"package-cert": "",
		},
		"acls": map[string]any{
			"allowed-acls": profile.Acls.AllowedAcls,
		},
		"issuer": "pki_internal",
	}

	data, err := json.MarshalIndent(profileMap, "", "    ")
	if err != nil {
		return fmt.Errorf("failed to marshal profile: %w", err)
	}

	return os.WriteFile(profilePath, data, 0644)
}

// loadAppCertPEM reads the certificate chain that signs HAPs from an embedded
// resource, normalised to the form stored in provisioning profiles.
func loadAppCertPEM(certFile string) (string, error) {
	certPath, err := ExtractResource(certFile)
	if err != nil {
		return "", fmt.Errorf("%s not found: %w", certFile, err)
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", fmt.Errorf("failed to read %s: %w", certFile, err)
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	return strings.TrimSpace(text) + "\n", nil
}

// alignProfileAppCert points the bundle-info certificate at the certificate
// that signs the HAP, so SignApp accepts the profile.
func alignProfileAppCert(profile *Profile, appCert string) {
	if profile.Type == "debug" {
		profile.BundleInfo.DevelopmentCertificate = appCert
		profile.BundleInfo.DistributionCertificate = ""
		return
	}
	profile.BundleInfo.DistributionCertificate = appCert
	profile.BundleInfo.DevelopmentCertificate = ""
}

// alignedProfileFile returns a profile file whose bundle-info certificate
// matches appCert. An already matching input is returned unchanged; otherwise
// a rewritten temporary copy is created and its cleanup is returned.
func alignedProfileFile(profilePath string, appCert string) (string, func(), error) {
	data, err := os.ReadFile(profilePath)
	if err != nil {
		return "", nil, fmt.Errorf("failed to read profile: %w", err)
	}

	var probe struct {
		Type       string `json:"type"`
		BundleInfo struct {
			Development  string `json:"development-certificate"`
			Distribution string `json:"distribution-certificate"`
		} `json:"bundle-info"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return "", nil, fmt.Errorf("failed to parse profile: %w", err)
	}
	if probe.Type == "debug" {
		if probe.BundleInfo.Development == appCert && probe.BundleInfo.Distribution == "" {
			return profilePath, func() {}, nil
		}
	} else if probe.BundleInfo.Distribution == appCert {
		return profilePath, func() {}, nil
	}

	// Patch the JSON instead of round-tripping it through Profile, which
	// would drop fields this tool does not model (uuid, version-*, ...).
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", nil, fmt.Errorf("failed to parse profile: %w", err)
	}
	bundleInfo := map[string]json.RawMessage{}
	if raw, ok := doc["bundle-info"]; ok {
		if err := json.Unmarshal(raw, &bundleInfo); err != nil {
			return "", nil, fmt.Errorf("failed to parse bundle-info: %w", err)
		}
	}
	certJSON, err := json.Marshal(appCert)
	if err != nil {
		return "", nil, err
	}
	if probe.Type == "debug" {
		bundleInfo["development-certificate"] = certJSON
		delete(bundleInfo, "distribution-certificate")
	} else {
		bundleInfo["distribution-certificate"] = certJSON
		delete(bundleInfo, "development-certificate")
	}
	rawBundleInfo, err := json.Marshal(bundleInfo)
	if err != nil {
		return "", nil, err
	}
	doc["bundle-info"] = rawBundleInfo
	out, err := json.MarshalIndent(doc, "", "    ")
	if err != nil {
		return "", nil, fmt.Errorf("failed to marshal profile: %w", err)
	}

	tmp, err := os.CreateTemp("", "ohosign-profile-*.json")
	if err != nil {
		return "", nil, err
	}
	name := tmp.Name()
	cleanup := func() { os.Remove(name) }
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		cleanup()
		return "", nil, err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return name, cleanup, nil
}

func resolveAppIdentifier(hapPath string, bundleName string, explicit string) string {
	if explicit != "" {
		return explicit
	}
	if existing := existingAppIdentifier(hapPath); existing != "" {
		return existing
	}
	return deriveAppIdentifier(bundleName)
}

func existingAppIdentifier(hapPath string) string {
	tmp, err := os.CreateTemp("", "ohosign-profile-*.json")
	if err != nil {
		return ""
	}
	tmpPath := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpPath)

	profile, err := dumpProfile(hapPath, tmpPath, "", "", false)
	if err != nil || profile == nil {
		return ""
	}
	return profile.BundleInfo.AppIdentifier
}

func deriveAppIdentifier(bundleName string) string {
	sum := sha256.Sum256([]byte(bundleName))
	return strconv.FormatUint(binary.BigEndian.Uint64(sum[:8])%appIdentifierRange, 10)
}

func generateUUID() string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		time.Now().Unix(),
		time.Now().UnixNano()%65536,
		time.Now().UnixNano()%65536,
		time.Now().UnixNano()%65536,
		time.Now().UnixNano())
}

func filterBundleInfo(b BundleInfo) map[string]any {
	m := map[string]any{
		"developer-id":   b.DeveloperID,
		"bundle-name":    b.BundleName,
		"apl":            b.Apl,
		"app-feature":    b.AppFeature,
		"app-identifier": b.AppIdentifier,
	}
	if b.DevelopmentCertificate != "" {
		m["development-certificate"] = b.DevelopmentCertificate
	}
	if b.DistributionCertificate != "" {
		m["distribution-certificate"] = b.DistributionCertificate
	}
	return m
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

	return signtool.SignProfile(signtool.SignProfileOptions{
		Mode:            "localSign",
		KeyAlias:        cfg.ProfileKeyAlias,
		KeyPwd:          cfg.ProfileKeyPwd,
		ProfileCertFile: certPath,
		InFile:          profilePath,
		OutFile:         outputPath,
		SignAlg:         cfg.ProfileSignAlg,
		KeystoreFile:    keystorePath,
		KeystorePwd:     cfg.KeystorePwd,
	})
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

	return signtool.SignApp(signtool.SignAppOptions{
		Mode:              "localSign",
		KeyAlias:          cfg.AppKeyAlias,
		KeyPwd:            cfg.AppKeyPwd,
		AppCertFile:       appCertPath,
		ProfileFile:       signedProfilePath,
		InFile:            hapPath,
		OutFile:           outputPath,
		SignAlg:           cfg.AppSignAlg,
		KeystoreFile:      keystorePath,
		KeystorePwd:       cfg.KeystorePwd,
		SignCode:          true,
		PermSign:          true,
		CompatibleVersion: 9,
	})
}
