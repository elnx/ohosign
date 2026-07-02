package main

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

var aplLevels = []string{"normal", "system_basic", "system_core"}

var distributionTypes = []string{
	"app_gallery", "enterprise", "enterprise_normal", "enterprise_mdm",
	"internaltesting", "os_integration", "crowdtesting", "none",
}

type Profile struct {
	Type               string     `json:"type"`
	BundleInfo         BundleInfo `json:"bundle-info"`
	AppDistributionType string    `json:"app-distribution-type"`
	Acls               Acls       `json:"acls"`
	Validity           Validity   `json:"validity"`
	Permissions        *Permissions `json:"permissions,omitempty"`
	DebugInfo          *DebugInfo   `json:"debug-info,omitempty"`
}

type BundleInfo struct {
	DeveloperID           string `json:"developer-id"`
	BundleName            string `json:"bundle-name"`
	Apl                   string `json:"apl"`
	AppFeature            string `json:"app-feature"`
	AppIdentifier         string `json:"app-identifier,omitempty"`
	DevelopmentCertificate string `json:"development-certificate,omitempty"`
	DistributionCertificate string `json:"distribution-certificate,omitempty"`
}

type Acls struct {
	AllowedAcls []string `json:"allowed-acls"`
}

type Validity struct {
	NotBefore int64 `json:"not-before"`
	NotAfter  int64 `json:"not-after"`
}

type Permissions struct {
	RestrictedPermissions []string `json:"restricted-permissions,omitempty"`
	RestrictedCapabilities []string `json:"restricted-capabilities,omitempty"`
}

type DebugInfo struct {
	DeviceIDType string   `json:"device-id-type,omitempty"`
	DeviceIDs    []string `json:"device-ids,omitempty"`
}

type ModuleJSON struct {
	App  ModuleApp  `json:"app"`
	Module ModuleData `json:"module"`
}

type ModuleApp struct {
	BundleName string      `json:"bundleName"`
	Label      interface{} `json:"label"`
}

type ModuleData struct {
	RequestPermissions []map[string]interface{} `json:"requestPermissions,omitempty"`
}

func replaceExt(path, newExt string) string {
	ext := filepath.Ext(path)
	return path[:len(path)-len(ext)] + newExt
}

func dumpProfile(hapPath string, outPath string, cerPath string, p7bPath string, verify bool) (*Profile, error) {
	absHapPath, err := filepath.Abs(hapPath)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve hap path: %w", err)
	}
	if _, err := os.Stat(absHapPath); os.IsNotExist(err) {
		return nil, fmt.Errorf("hap file %s does not exist", absHapPath)
	}

	if outPath == "" {
		outPath = replaceExt(hapPath, ".json")
	}

	if !verify {
		tempP7b := "~"
		tempCer := "~"
		if cerPath != "" {
			tempCer = cerPath
		}
		if p7bPath != "" {
			tempP7b = p7bPath
		}

		jarPath, err := ExtractResource("hap-sign-tool.jar")
		if err != nil {
			return nil, err
		}

		if err := runFastDumpHap(jarPath, absHapPath, tempP7b, tempCer, outPath); err != nil {
			return nil, fmt.Errorf("failed to dump signed profile from hap: %w", err)
		}

		data, err := os.ReadFile(outPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read dumped profile: %w", err)
		}

		var profile Profile
		if err := json.Unmarshal(data, &profile); err != nil {
			return nil, fmt.Errorf("failed to parse profile JSON: %w", err)
		}

		return &profile, nil
	}

	jarPath, err := ExtractResource("hap-sign-tool.jar")
	if err != nil {
		return nil, err
	}

	tempCer := outPath + ".temp.cer"
	tempP7b := outPath + ".temp.p7b"

	if err := runJava(jarPath, "verify-app", "-inFile", absHapPath, "-outCertChain", tempCer, "-outProfile", tempP7b); err != nil {
		return nil, fmt.Errorf("failed to dump signed profile from hap: %w", err)
	}

	p7bData, err := os.ReadFile(tempP7b)
	if err != nil {
		return nil, fmt.Errorf("failed to read temp p7b: %w", err)
	}

	var profile *Profile
	profileFrom := "none"

	if len(p7bData) > 0 && p7bData[0] == '{' {
		var p Profile
		if err := json.Unmarshal(p7bData, &p); err != nil {
			return nil, fmt.Errorf("failed to parse direct profile JSON: %w", err)
		}
		profile = &p
		profileFrom = "direct"
	} else {
		tempJSON := outPath + ".temp.json"
		if err := runJava(jarPath, "verify-profile", "-inFile", tempP7b, "-outFile", tempJSON); err == nil {
			jsonData, err := os.ReadFile(tempJSON)
			if err != nil {
				return nil, fmt.Errorf("failed to read temp json: %w", err)
			}
			var result map[string]interface{}
			if err := json.Unmarshal(jsonData, &result); err != nil {
				return nil, fmt.Errorf("failed to parse verify result: %w", err)
			}
			if content, ok := result["content"]; ok {
				contentBytes, _ := json.Marshal(content)
				var p Profile
				if err := json.Unmarshal(contentBytes, &p); err != nil {
					return nil, fmt.Errorf("failed to parse profile from content: %w", err)
				}
				profile = &p
				profileFrom = "cert"
			}
			os.Remove(tempJSON)
		}
	}

	if profileFrom != "none" {
		data, _ := json.MarshalIndent(profile, "", "    ")
		os.WriteFile(outPath, data, 0644)
		fmt.Printf("Dumped profile to %s\n", outPath)
	}

	if cerPath != "" {
		os.Rename(tempCer, cerPath)
	} else {
		os.Remove(tempCer)
	}

	if p7bPath != "" && profileFrom == "cert" {
		os.Rename(tempP7b, p7bPath)
	} else {
		os.Remove(tempP7b)
	}

	if profile == nil {
		return nil, fmt.Errorf("failed to dump profile from hap")
	}

	return profile, nil
}

func fetchBundleNameAndPermissions(hapPath string, moduleJSONPath string) (string, []string, error) {
	if hapPath == "" && moduleJSONPath == "" {
		return "", nil, fmt.Errorf("either hap_path or module_json_path must be provided")
	}
	if hapPath != "" && moduleJSONPath != "" {
		return "", nil, fmt.Errorf("both hap_path and module_json_path provided, only one should be used")
	}

	var jsonText string
	if hapPath != "" {
		zr, err := zip.OpenReader(hapPath)
		if err != nil {
			return "", nil, fmt.Errorf("failed to open hap file: %w", err)
		}
		defer zr.Close()

		for _, f := range zr.File {
			if f.Name == "module.json" {
				rc, err := f.Open()
				if err != nil {
					return "", nil, fmt.Errorf("failed to open module.json: %w", err)
				}
				data, err := io.ReadAll(rc)
				rc.Close()
				if err != nil {
					return "", nil, fmt.Errorf("failed to read module.json: %w", err)
				}
				jsonText = string(data)
				break
			}
		}
		if jsonText == "" {
			return "", nil, fmt.Errorf("module.json not found in hap file")
		}
	} else {
		data, err := os.ReadFile(moduleJSONPath)
		if err != nil {
			return "", nil, fmt.Errorf("failed to read module.json: %w", err)
		}
		jsonText = string(data)
	}

	var module ModuleJSON
	if err := json.Unmarshal([]byte(jsonText), &module); err != nil {
		return "", nil, fmt.Errorf("failed to parse module.json: %w", err)
	}

	var perms []string
	if module.Module.RequestPermissions != nil {
		for _, perm := range module.Module.RequestPermissions {
			if name, ok := perm["name"].(string); ok {
				perms = append(perms, name)
			}
		}
	}

	return module.App.BundleName, perms, nil
}

func getOhAppCert() (string, error) {
	p, err := ExtractResource("oh_app.cer")
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func aplIndex(apl string) int {
	for i, level := range aplLevels {
		if level == apl {
			return i
		}
	}
	return 0
}

func AdjustProfile(profile *Profile, apl string, bundleName string, appIdentifier string,
	acls []string, addAcls []string, removeAcls []string, distributionType string,
	hapPath string, moduleJSONPath string, profileType string) (*Profile, error) {

	if profileType != "" {
		profile.Type = profileType
	}
	if apl != "" {
		profile.BundleInfo.Apl = apl
		if apl == "normal" {
			profile.BundleInfo.AppFeature = "hos_normal_app"
		} else {
			profile.BundleInfo.AppFeature = "hos_system_app"
		}
	}
	if distributionType != "" {
		profile.AppDistributionType = distributionType
	}
	if appIdentifier != "" {
		profile.BundleInfo.AppIdentifier = appIdentifier
	}

	hasCert := false
	if profile.BundleInfo.DevelopmentCertificate != "" {
		cert, err := getOhAppCert()
		if err != nil {
			return nil, fmt.Errorf("failed to get OH app cert: %w", err)
		}
		profile.BundleInfo.DevelopmentCertificate = cert
		hasCert = true
	}
	if profile.BundleInfo.DistributionCertificate != "" {
		cert, err := getOhAppCert()
		if err != nil {
			return nil, fmt.Errorf("failed to get OH app cert: %w", err)
		}
		profile.BundleInfo.DistributionCertificate = cert
		hasCert = true
	}
	if !hasCert {
		cert, err := getOhAppCert()
		if err != nil {
			return nil, fmt.Errorf("failed to get OH app cert: %w", err)
		}
		if profile.Type == "release" {
			profile.BundleInfo.DistributionCertificate = cert
		} else if profile.Type == "debug" {
			profile.BundleInfo.DevelopmentCertificate = cert
		}
	}

	profile.Validity.NotBefore = 1594865258
	profile.Validity.NotAfter = time.Now().AddDate(5, 0, 0).UnixMilli()

	if acls == nil {
		acls = profile.Acls.AllowedAcls
	}

	aclSet := make(map[string]bool)
	for _, acl := range acls {
		aclSet[acl] = true
	}
	for _, acl := range addAcls {
		aclSet[acl] = true
	}
	for _, acl := range removeAcls {
		delete(aclSet, acl)
	}
	delete(aclSet, "")

	if hapPath != "" || moduleJSONPath != "" {
		bn, modulePerms, err := fetchBundleNameAndPermissions(hapPath, moduleJSONPath)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch bundle info from hap: %w", err)
		}
		for _, perm := range modulePerms {
			aclSet[perm] = true
		}
		if bundleName == "" {
			bundleName = bn
		}
	}

	if bundleName != "" {
		profile.BundleInfo.BundleName = bundleName
	}

	currentAplIdx := aplIndex(profile.BundleInfo.Apl)

	defs, err := loadPermDefs()
	if err != nil {
		return nil, err
	}

	var requiredAplIdx int = currentAplIdx
	for acl := range aclSet {
		if def, ok := defs.nameMap[acl]; ok {
			if !def.ProvisionEnable {
				idx := aplIndex(def.AvailableLevel)
				if idx > requiredAplIdx {
					requiredAplIdx = idx
				}
			}
		}
	}

	if requiredAplIdx != currentAplIdx {
		fmt.Printf("Require higher APL, %s => %s\n", aplLevels[currentAplIdx], aplLevels[requiredAplIdx])
		profile.BundleInfo.Apl = aplLevels[requiredAplIdx]
	}

	requireMDM := false
	for acl := range aclSet {
		if def, ok := defs.nameMap[acl]; ok {
			if def.AvailableType == "MDM" {
				requireMDM = true
				break
			}
		}
	}
	if requireMDM {
		if profile.AppDistributionType != "none" && profile.AppDistributionType != "enterprise_mdm" {
			fmt.Printf("Require MDM as distribution type, %s => enterprise_mdm\n", profile.AppDistributionType)
			profile.AppDistributionType = "enterprise_mdm"
		}
		if profile.Type != "debug" {
			fmt.Printf("Require debug profile type for MDM (shell install), %s => debug\n", profile.Type)
			profile.Type = "debug"
		}
	}

	var filteredAcls []string
	for acl := range aclSet {
		if def, ok := defs.nameMap[acl]; ok {
			if !def.ProvisionEnable {
				if aplIndex(def.AvailableLevel) > requiredAplIdx {
					return nil, fmt.Errorf("cannot grant %s: provisionEnable=false and APL %s < required %s",
						acl, aplLevels[requiredAplIdx], def.AvailableLevel)
				}
				continue
			}
			filteredAcls = append(filteredAcls, acl)
		} else {
			filteredAcls = append(filteredAcls, acl)
		}
	}

	profile.Acls.AllowedAcls = filteredAcls

	return profile, nil
}

func InsertPermsToHap(hapPath string, perms []string, zipAlignPath string) error {
	if _, err := os.Stat(hapPath); os.IsNotExist(err) {
		return fmt.Errorf("hap file %s does not exist", hapPath)
	}

	tmpPath := hapPath + ".tmp"
	defer os.Remove(tmpPath)

	zr, err := zip.OpenReader(hapPath)
	if err != nil {
		return fmt.Errorf("failed to open hap: %w", err)
	}
	defer zr.Close()

	tmpFile, err := os.Create(tmpPath)
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	defer tmpFile.Close()

	w := zip.NewWriter(tmpFile)
	defer w.Close()

	for _, f := range zr.File {
		if f.Name == "module.json" {
			rc, err := f.Open()
			if err != nil {
				return fmt.Errorf("failed to open %s in hap: %w", f.Name, err)
			}
			data, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				return fmt.Errorf("failed to read %s: %w", f.Name, err)
			}

			var module ModuleJSON
			if err := json.Unmarshal(data, &module); err != nil {
				return fmt.Errorf("failed to parse module.json: %w", err)
			}

			label := ""
			switch v := module.App.Label.(type) {
			case string:
				label = v
			case map[string]interface{}:
				if s, ok := v["$string"].(string); ok {
					label = s
				}
			}

			if module.Module.RequestPermissions == nil {
				module.Module.RequestPermissions = []map[string]interface{}{}
			}

			for _, perm := range perms {
				module.Module.RequestPermissions = append(module.Module.RequestPermissions, map[string]interface{}{
					"name": perm,
					"usedScene": map[string]interface{}{
						"when": "always",
					},
					"reason": label,
				})
			}

			newData, err := json.Marshal(module)
			if err != nil {
				return fmt.Errorf("failed to marshal module.json: %w", err)
			}
			fw, err := w.CreateHeader(&zip.FileHeader{
				Name:   f.Name,
				Method: zip.Store,
			})
			if err != nil {
				return fmt.Errorf("failed to create zip entry %s: %w", f.Name, err)
			}
			if _, err := fw.Write(newData); err != nil {
				return fmt.Errorf("failed to write %s: %w", f.Name, err)
			}
		} else {
			rc, err := f.Open()
			if err != nil {
				return fmt.Errorf("failed to open %s in hap: %w", f.Name, err)
			}
			data, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				return fmt.Errorf("failed to read %s: %w", f.Name, err)
			}

			fw, err := w.CreateHeader(&zip.FileHeader{
				Name:   f.Name,
				Method: zip.Store,
			})
			if err != nil {
				return fmt.Errorf("failed to create zip entry %s: %w", f.Name, err)
			}
			if _, err := fw.Write(data); err != nil {
				return fmt.Errorf("failed to write %s: %w", f.Name, err)
			}
		}
	}

	if zipAlignPath != "" {
		if err := runZipAlign(zipAlignPath, tmpPath, hapPath); err != nil {
			return fmt.Errorf("zipalign failed: %w", err)
		}
	} else {
		os.Rename(tmpPath, hapPath)
	}

	return nil
}

func runZipAlign(zipAlignPath, inputPath, outputPath string) error {
	cmd := exec.Command(zipAlignPath, "-P", "16", "-f", "4", inputPath, outputPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("zipalign failed: %w\n%s", err, string(output))
	}
	return nil
}
