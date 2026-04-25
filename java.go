package main

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

func checkJavaAvailable() error {
	javaPath, err := exec.LookPath("java")
	if err != nil {
		return fmt.Errorf(
			"Java not found in PATH.\n" +
				"  Please install JRE/JDK 11 or higher and ensure 'java' is in your PATH.\n" +
				"  Download: https://adoptium.net/ or https://www.oracle.com/java/technologies/downloads/",
		)
	}

	version, major, err := getJavaVersion(javaPath)
	if err != nil {
		return fmt.Errorf("failed to detect Java version: %w\n  Java path: %s", err, javaPath)
	}

	if major < 11 {
		return fmt.Errorf(
			"Java version too old: %s (found %d, need >= 11).\n"+
				"  Please install JRE/JDK 11 or higher.\n"+
				"  Detected Java: %s",
			version, major, javaPath,
		)
	}

	return nil
}

func checkFastDumpHapAvailable(jarPath string) error {
	output, err := runJavaWithOutput(jarPath, "-help")
	_ = output
	if err != nil {
		return fmt.Errorf("hap-sign-tool.jar is not accessible: %w", err)
	}
	return nil
}

func getJavaVersion(javaPath string) (string, int, error) {
	cmd := exec.Command(javaPath, "-version")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	_ = cmd.Run()

	output := stderr.String()
	version := parseJavaVersion(output)
	if version == "" {
		return "", 0, fmt.Errorf("unable to parse java version from: %s", output)
	}

	major := parseJavaMajor(version)
	return version, major, nil
}

func parseJavaVersion(output string) string {
	re := regexp.MustCompile(`(?:java|openjdk)\s+version\s+"?([^"\s]+)"?`)
	matches := re.FindStringSubmatch(output)
	if len(matches) < 2 {
		return ""
	}
	return matches[1]
}

func parseJavaMajor(version string) int {
	v := version
	if strings.HasPrefix(v, "1.") {
		v = v[2:]
	}
	parts := strings.SplitN(v, ".", 2)
	if len(parts) == 0 {
		return 0
	}
	major, _ := strconv.Atoi(parts[0])
	return major
}

func runJava(jarPath string, args ...string) error {
	javaArgs := append([]string{"-jar", jarPath}, args...)
	cmd := exec.Command("java", javaArgs...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("java command failed: %w\n%s", err, string(output))
	}
	return nil
}

func runJavaWithOutput(jarPath string, args ...string) ([]byte, error) {
	javaArgs := append([]string{"-jar", jarPath}, args...)
	cmd := exec.Command("java", javaArgs...)
	return cmd.CombinedOutput()
}

func runFastDumpHap(jarPath string, hapPath, p7bOut, cerOut, jsonOut string) error {
	classPath, err := ExtractResource("FastDumpHap.class")
	if err != nil {
		return err
	}

	cp := jarPath + string(filepath.ListSeparator) + filepath.Dir(classPath)
	args := []string{
		"-cp", cp,
		"FastDumpHap",
		hapPath,
		p7bOut,
		cerOut,
		jsonOut,
	}
	cmd := exec.Command("java", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("FastDumpHap failed: %w\n%s", err, string(output))
	}
	return nil
}
