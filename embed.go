package main

import (
	"embed"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

//go:embed resources/hap-sign-tool.jar
//go:embed resources/permission_definitions.json
//go:embed resources/oh_app.cer
//go:embed resources/open_app.cer
//go:embed resources/open_profile.cer
//go:embed resources/FastDumpHap.class
//go:embed resources/keystore.p12
var resFS embed.FS

var (
	cacheDir  string
	cacheErr  error
	cacheOnce sync.Once
)

func initCache() {
	cacheOnce.Do(func() {
		userCache, err := os.UserCacheDir()
		if err != nil {
			userCache = os.TempDir()
		}
		cacheDir = filepath.Join(userCache, "ohosign")
		if err := os.MkdirAll(cacheDir, 0755); err != nil {
			cacheErr = fmt.Errorf("failed to create cache dir: %w", err)
		}
	})
}

func ExtractResource(name string) (string, error) {
	initCache()
	if cacheErr != nil {
		return "", cacheErr
	}

	target := filepath.Join(cacheDir, name)
	if info, err := os.Stat(target); err == nil {
		data, _ := resFS.ReadFile("resources/" + name)
		if info.Size() == int64(len(data)) {
			return target, nil
		}
	}

	data, err := resFS.ReadFile("resources/" + name)
	if err != nil {
		return "", fmt.Errorf("embedded resource %s not found: %w", name, err)
	}

	if err := os.WriteFile(target, data, 0644); err != nil {
		return "", fmt.Errorf("failed to extract %s: %w", name, err)
	}

	return target, nil
}

func GetEmbeddedPermDefs() ([]byte, error) {
	return resFS.ReadFile("resources/permission_definitions.json")
}
