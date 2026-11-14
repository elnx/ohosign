// Command hap-sign-tool is a pure-Go implementation of the OpenHarmony
// hap-sign-tool CLI, backed by github.com/ohosign/ohosign-go/hapsigntool.
package main

import (
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"

	signtool "github.com/ohosign/ohosign-go/hapsigntool"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "-h", "-help", "--help", "help":
		usage()
		return
	case "-v", "-version", "--version":
		fmt.Println("hap-sign-tool 1.0.0 (go)")
		return
	case "sign-profile":
		err = runSignProfile(os.Args[2:])
	case "verify-profile":
		err = runVerifyProfile(os.Args[2:])
	case "sign-app":
		err = runSignApp(os.Args[2:])
	case "verify-app":
		err = runVerifyApp(os.Args[2:])
	case "generate-app-cert", "generate-profile-cert":
		err = runGenerateCert(os.Args[1], os.Args[2:])
	default:
		err = fmt.Errorf("unsupported command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`USAGE: <sign-profile|verify-profile|sign-app|verify-app|generate-app-cert|generate-profile-cert> [options]

  sign-profile  -mode localSign -keyAlias ALIAS -profileCertFile CHAIN.pem -inFile profile.json
                -signAlg SHA256withECDSA -keystoreFile store.p12 -keystorePwd PWD -keyPwd PWD
                -outFile profile.p7b
  verify-profile -inFile profile.p7b [-outFile result.json]
  sign-app      -mode localSign -keyAlias ALIAS -appCertFile CHAIN.pem -profileFile profile.p7b
                -inFile app.hap -outFile app-signed.hap -signAlg SHA256withECDSA
                -keystoreFile store.p12 -keystorePwd PWD -keyPwd PWD
                [-signCode 1] [-permSign 1] [-compatibleVersion 9]
  verify-app    -inFile app-signed.hap [-outCertChain chain.cer] [-outProfile profile.p7b]
  generate-app-cert -keyAlias ALIAS -issuerKeyAlias CA_ALIAS -subject SUBJECT -issuer SUBJECT
                -profileCertFile? no: -rootCaCertFile root.cer -subCaCertFile sub.cer
                -keystoreFile store.p12 -keystorePwd PWD -keyPwd PWD [-issuerKeyPwd PWD]
                [-signAlg SHA256withECDSA] [-validity 3650] [-outForm certChain] -outFile cert.cer
`)
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

type commonFlags struct {
	mode, keyAlias, keyPwd, signAlg, keystoreFile, keystorePwd, inFile, outFile string
	pwdInputMode                                                                int
}

func addCommon(fs *flag.FlagSet, c *commonFlags) {
	fs.StringVar(&c.mode, "mode", "localSign", "localSign")
	fs.StringVar(&c.keyAlias, "keyAlias", "", "key alias")
	fs.StringVar(&c.keyPwd, "keyPwd", "", "key password")
	fs.StringVar(&c.signAlg, "signAlg", "SHA256withECDSA", "signature algorithm")
	fs.StringVar(&c.keystoreFile, "keystoreFile", "", "PKCS#12 keystore")
	fs.StringVar(&c.keystorePwd, "keystorePwd", "", "keystore password")
	fs.StringVar(&c.inFile, "inFile", "", "input file")
	fs.StringVar(&c.outFile, "outFile", "", "output file")
	fs.IntVar(&c.pwdInputMode, "pwdInputMode", 0, "0=command line, 1=interactive")
}

func runSignProfile(args []string) error {
	fs := newFlagSet("sign-profile")
	var c commonFlags
	var profileCertFile string
	addCommon(fs, &c)
	fs.StringVar(&profileCertFile, "profileCertFile", "", "profile certificate chain")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return signtool.SignProfile(signtool.SignProfileOptions{
		Mode:            c.mode,
		KeyAlias:        c.keyAlias,
		KeyPwd:          c.keyPwd,
		ProfileCertFile: profileCertFile,
		InFile:          c.inFile,
		OutFile:         c.outFile,
		SignAlg:         c.signAlg,
		KeystoreFile:    c.keystoreFile,
		KeystorePwd:     c.keystorePwd,
	})
}

func runVerifyProfile(args []string) error {
	fs := newFlagSet("verify-profile")
	var in, out string
	fs.StringVar(&in, "inFile", "", "signed profile")
	fs.StringVar(&out, "outFile", "", "result JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := signtool.VerifyProfileFile(in)
	if err != nil {
		return err
	}
	if out != "" {
		var content any
		_ = json.Unmarshal(res.Content, &content)
		b, _ := json.MarshalIndent(map[string]any{"result": true, "content": content}, "", "    ")
		if err := os.WriteFile(out, b, 0o644); err != nil {
			return err
		}
	}
	fmt.Println("verify profile success")
	return nil
}

func runSignApp(args []string) error {
	fs := newFlagSet("sign-app")
	var c commonFlags
	var appCertFile, profileFile, signCode, permSign, inForm string
	var compatibleVersion int
	addCommon(fs, &c)
	fs.StringVar(&appCertFile, "appCertFile", "", "app certificate chain")
	fs.StringVar(&profileFile, "profileFile", "", "signed profile")
	fs.StringVar(&signCode, "signCode", "1", "1=enable code signing")
	fs.StringVar(&permSign, "permSign", "1", "1=enable permission signing")
	fs.StringVar(&inForm, "inForm", "zip", "zip")
	fs.IntVar(&compatibleVersion, "compatibleVersion", 9, "min compatible api version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if inForm != "" && inForm != "zip" {
		return fmt.Errorf("inForm %q is not supported by the Go implementation yet", inForm)
	}
	sc, err := parseFlagBool(signCode)
	if err != nil {
		return err
	}
	ps, err := parseFlagBool(permSign)
	if err != nil {
		return err
	}
	return signtool.SignApp(signtool.SignAppOptions{
		Mode:              c.mode,
		KeyAlias:          c.keyAlias,
		KeyPwd:            c.keyPwd,
		AppCertFile:       appCertFile,
		ProfileFile:       profileFile,
		InFile:            c.inFile,
		OutFile:           c.outFile,
		SignAlg:           c.signAlg,
		KeystoreFile:      c.keystoreFile,
		KeystorePwd:       c.keystorePwd,
		SignCode:          sc,
		PermSign:          ps,
		CompatibleVersion: compatibleVersion,
	})
}

func runVerifyApp(args []string) error {
	fs := newFlagSet("verify-app")
	var in, certOut, profileOut string
	fs.StringVar(&in, "inFile", "", "signed app")
	fs.StringVar(&certOut, "outCertChain", "", "output certificate chain")
	fs.StringVar(&profileOut, "outProfile", "", "output signed profile")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := signtool.VerifyAppFile(in)
	if err != nil {
		return err
	}
	if certOut != "" {
		var out []byte
		for _, c := range res.Certificates {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		if err := os.WriteFile(certOut, out, 0o644); err != nil {
			return err
		}
	}
	if profileOut != "" {
		if err := os.WriteFile(profileOut, res.ProfileP7B, 0o644); err != nil {
			return err
		}
	}
	fmt.Println("verify-app success")
	return nil
}

func runGenerateCert(cmd string, args []string) error {
	fs := newFlagSet(cmd)
	var o signtool.GenerateAppCertOptions
	var validity int
	fs.StringVar(&o.KeyAlias, "keyAlias", "", "subject key alias")
	fs.StringVar(&o.KeyPwd, "keyPwd", "", "subject key password")
	fs.StringVar(&o.SignAlg, "signAlg", "SHA256withECDSA", "signature algorithm")
	fs.StringVar(&o.Issuer, "issuer", "", "issuer DN")
	fs.StringVar(&o.IssuerKeyAlias, "issuerKeyAlias", "", "issuer key alias")
	fs.StringVar(&o.IssuerKeyPwd, "issuerKeyPwd", "", "issuer key password")
	fs.StringVar(&o.Subject, "subject", "", "subject DN")
	fs.StringVar(&o.KeystoreFile, "keystoreFile", "", "keystore")
	fs.StringVar(&o.KeystorePwd, "keystorePwd", "", "keystore password")
	fs.StringVar(&o.RootCaCertFile, "rootCaCertFile", "", "root CA certificate")
	fs.StringVar(&o.SubCaCertFile, "subCaCertFile", "", "sub CA certificate")
	fs.StringVar(&o.OutForm, "outForm", "certChain", "cert or certChain")
	fs.StringVar(&o.OutFile, "outFile", "", "output file")
	fs.IntVar(&validity, "validity", 3650, "validity days")
	if err := fs.Parse(args); err != nil {
		return err
	}
	o.ValidityDays = validity
	o.IsProfileCert = cmd == "generate-profile-cert"
	return signtool.GenerateAppCert(o)
}

func parseFlagBool(s string) (bool, error) {
	if s == "" {
		return true, nil
	}
	switch s {
	case "1", "true", "TRUE", "True":
		return true, nil
	case "0", "false", "FALSE", "False":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q (expected 1 or 0)", s)
	}
}
