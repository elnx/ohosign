package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	version = "1.0.0"
)

func main() {
	rootCmd := &cobra.Command{
		Use:     "ohosign",
		Short:   "OpenHarmony signing tool",
		Long:    "A tool for signing and managing OpenHarmony HAP packages and profiles.",
		Version: version,
	}

	rootCmd.AddCommand(dumpCmd())
	rootCmd.AddCommand(adjustCmd())
	rootCmd.AddCommand(updateCmd())
	rootCmd.AddCommand(signCmd())
	rootCmd.AddCommand(autoCmd())

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func dumpCmd() *cobra.Command {
	var (
		output string
		cer    string
		p7b    string
		verify bool
	)

	cmd := &cobra.Command{
		Use:   "dump <hap_path>",
		Short: "Dump profile from a HAP file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			hapPath := args[0]
			outPath := output
			if outPath == "" {
				outPath = replaceExt(hapPath, ".json")
			}

			profile, err := dumpProfile(hapPath, outPath, cer, p7b, verify)
			if err != nil {
				return err
			}

			data, _ := json.MarshalIndent(profile, "", "    ")
			fmt.Println(string(data))
			return nil
		},
	}

	cmd.Flags().StringVarP(&output, "output", "o", "", "output unsigned profile path")
	cmd.Flags().StringVarP(&cer, "cer", "c", "", "output cert path")
	cmd.Flags().StringVarP(&p7b, "p7b", "p", "", "output signed profile path")
	cmd.Flags().BoolVarP(&verify, "verify", "V", false, "do verify")

	return cmd
}

func adjustCmd() *cobra.Command {
	var (
		apl              string
		bundleName       string
		appIdentifier    string
		acls             []string
		addAcls          []string
		removeAcls       []string
		distributionType string
		hapPath          string
		moduleJSONPath   string
		output           string
		profileType      string
		insertPerms      []string
		dump             bool
		zipAlign         string
	)

	cmd := &cobra.Command{
		Use:   "adjust <profile_path>",
		Short: "Adjust profile JSON",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			profilePath := args[0]

			var profile *Profile
			var err error

			if dump {
				if hapPath == "" {
					return fmt.Errorf("--dump requires --hap-path to be set")
				}
				if output == "" {
					return fmt.Errorf("--dump requires --output to be set (as profile output path)")
				}
				profile, err = dumpProfile(hapPath, "", "", "", false)
				if err != nil {
					return err
				}
			} else {
				data, err := os.ReadFile(profilePath)
				if err != nil {
					return fmt.Errorf("failed to read profile: %w", err)
				}
				if err := json.Unmarshal(data, &profile); err != nil {
					return fmt.Errorf("failed to parse profile: %w", err)
				}
			}

			if insertPerms != nil && len(insertPerms) > 0 {
				if hapPath == "" {
					return fmt.Errorf("--insert-perms requires --hap-path to be set")
				}
				mappedPerms, err := MapPermissionList(insertPerms)
				if err != nil {
					return err
				}
				if err := InsertPermsToHap(hapPath, mappedPerms, zipAlign); err != nil {
					return err
				}
			}

			mappedAcls, err := MapPermissionList(acls)
			if err != nil {
				return err
			}
			mappedAddAcls, err := MapPermissionList(addAcls)
			if err != nil {
				return err
			}
			mappedRemoveAcls, err := MapPermissionList(removeAcls)
			if err != nil {
				return err
			}

			profile, err = AdjustProfile(profile, apl, bundleName, appIdentifier,
				mappedAcls, mappedAddAcls, mappedRemoveAcls, distributionType,
				hapPath, moduleJSONPath, profileType)
			if err != nil {
				return err
			}

			outPath := output
			if outPath == "" {
				outPath = profilePath
			}

			data, err := json.MarshalIndent(profile, "", "    ")
			if err != nil {
				return fmt.Errorf("failed to marshal profile: %w", err)
			}

			if err := os.WriteFile(outPath, data, 0644); err != nil {
				return fmt.Errorf("failed to write profile: %w", err)
			}

			fmt.Printf("Profile adjusted and saved to %s\n", outPath)
			return nil
		},
	}

	cmd.Flags().StringVarP(&apl, "apl", "a", "", "application profile level (normal, system_basic, system_core)")
	cmd.Flags().StringVarP(&bundleName, "bundle-name", "b", "", "bundle name")
	cmd.Flags().StringVarP(&appIdentifier, "app-identifier", "i", "", "application identifier")
	cmd.Flags().StringSliceVarP(&acls, "acls", "l", nil, "allowed acls")
	cmd.Flags().StringSliceVarP(&addAcls, "add-acls", "A", nil, "add acls")
	cmd.Flags().StringSliceVarP(&removeAcls, "remove-acls", "R", nil, "remove acls")
	cmd.Flags().StringVarP(&distributionType, "distribution-type", "d", "", "application distribution type")
	cmd.Flags().StringVarP(&hapPath, "hap-path", "H", "", "path to hap file")
	cmd.Flags().StringVarP(&moduleJSONPath, "module-json-path", "M", "", "path to module.json for fetching permissions")
	cmd.Flags().StringVarP(&output, "output", "o", "", "output path of the adjusted profile")
	cmd.Flags().StringVarP(&profileType, "type", "t", "", "profile type, debug or release")
	cmd.Flags().StringSliceVarP(&insertPerms, "insert-perms", "I", nil, "insert permissions to hap file")
	cmd.Flags().BoolVarP(&dump, "dump", "D", false, "dump profile from hap file")
	cmd.Flags().StringVar(&zipAlign, "zipalign", "", "path to zipalign executable (optional)")

	return cmd
}

func updateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Update permission definitions and certificate",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := updateCertificate(); err != nil {
				return fmt.Errorf("failed to update certificate: %w", err)
			}
			if err := updatePermissionDefinitions(); err != nil {
				return fmt.Errorf("failed to update permission definitions: %w", err)
			}
			return nil
		},
	}
	return cmd
}

func autoCmd() *cobra.Command {
	var (
		output        string
		keepTemp      bool
		keystore      string
		keyPwd        string
		storePwd      string
		appIdentifier string
	)

	cmd := &cobra.Command{
		Use:   "auto <hap_path>",
		Short: "Auto-detect ACLs from HAP and sign in one step",
		Long: `Automatically extract permissions from HAP's module.json,
generate a profile with all ACLs, sign the profile, then sign the HAP.

This is the "arbitrary sign" workflow - just provide an unsigned HAP.

The app-identifier of the generated profile is taken from the HAP's existing
profile when present, otherwise derived from the bundle name, so re-signing the
same app always yields the same appIdentifier.

Environment variables read only by this command:
  OHOSIGN_APL          initial bundle-info.apl (default: normal); when
                       OHOSIGN_APP_FEATURE is unset, app-feature follows it
                       (normal => hos_normal_app, otherwise hos_system_app)
  OHOSIGN_APP_FEATURE  overrides bundle-info.app-feature

AdjustProfile may still raise apl when the requested permissions require it.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			hapPath := args[0]

			cfg := DefaultAutoSignConfig()

			if keystore != "" {
				cfg.KeystoreFile = keystore
			}
			if storePwd != "" {
				cfg.KeystorePwd = storePwd
			}
			if keyPwd != "" {
				cfg.AppKeyPwd = keyPwd
				cfg.ProfileKeyPwd = keyPwd
			}

			return AutoSignHap(hapPath, output, cfg, keepTemp, appIdentifier)
		},
	}

	cmd.Flags().StringVarP(&output, "output", "o", "", "output signed HAP path (default: <name>-signed.hap)")
	cmd.Flags().StringVarP(&appIdentifier, "app-identifier", "i", "", "application identifier (default: reuse the value in the HAP, else derive from bundle name)")
	cmd.Flags().BoolVar(&keepTemp, "keep-temp", false, "keep temporary profile.json and .p7b files")
	cmd.Flags().StringVar(&keystore, "keystore", "", "keystore file (default: keystore.p12)")
	cmd.Flags().StringVar(&storePwd, "store-pwd", "", "keystore password (default: 123456)")
	cmd.Flags().StringVar(&keyPwd, "key-pwd", "", "key password (default: 123456)")

	return cmd
}

func signCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Sign profile or HAP",
	}

	cmd.AddCommand(signProfileCmd())
	cmd.AddCommand(signHapCmd())

	return cmd
}

func signProfileCmd() *cobra.Command {
	var (
		apl              string
		bundleName       string
		appIdentifier    string
		acls             []string
		addAcls          []string
		removeAcls       []string
		distributionType string
		hapPath          string
		moduleJSONPath   string
		output           string
		profileType      string
		insertPerms      []string
		dump             bool
		zipAlign         string
	)

	cmd := &cobra.Command{
		Use:   "profile <profile_path>",
		Short: "Sign a profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			profilePath := args[0]

			outputPath := output
			if outputPath == "" {
				outputPath = replaceExt(profilePath, ".p7b")
			}

			if dump || apl != "" || bundleName != "" || appIdentifier != "" ||
				acls != nil || addAcls != nil || removeAcls != nil ||
				distributionType != "" || hapPath != "" || moduleJSONPath != "" ||
				profileType != "" || insertPerms != nil {

				var profile *Profile
				var err error

				if dump {
					if hapPath == "" {
						return fmt.Errorf("--dump requires --hap-path to be set")
					}
					profile, err = dumpProfile(hapPath, "", "", "", false)
					if err != nil {
						return err
					}
				} else {
					data, err := os.ReadFile(profilePath)
					if err != nil {
						return fmt.Errorf("failed to read profile: %w", err)
					}
					if err := json.Unmarshal(data, &profile); err != nil {
						return fmt.Errorf("failed to parse profile: %w", err)
					}
				}

				if insertPerms != nil && len(insertPerms) > 0 {
					if hapPath == "" {
						return fmt.Errorf("--insert-perms requires --hap-path to be set")
					}
					mappedPerms, err := MapPermissionList(insertPerms)
					if err != nil {
						return err
					}
					if err := InsertPermsToHap(hapPath, mappedPerms, zipAlign); err != nil {
						return err
					}
				}

				mappedAcls, err := MapPermissionList(acls)
				if err != nil {
					return err
				}
				mappedAddAcls, err := MapPermissionList(addAcls)
				if err != nil {
					return err
				}
				mappedRemoveAcls, err := MapPermissionList(removeAcls)
				if err != nil {
					return err
				}

				profile, err = AdjustProfile(profile, apl, bundleName, appIdentifier,
					mappedAcls, mappedAddAcls, mappedRemoveAcls, distributionType,
					hapPath, moduleJSONPath, profileType)
				if err != nil {
					return err
				}

				data, err := json.MarshalIndent(profile, "", "    ")
				if err != nil {
					return fmt.Errorf("failed to marshal profile: %w", err)
				}
				if err := os.WriteFile(profilePath, data, 0644); err != nil {
					return fmt.Errorf("failed to write adjusted profile: %w", err)
				}
			}

			if err := signProfileWithConfig(profilePath, outputPath, DefaultAutoSignConfig()); err != nil {
				return err
			}

			fmt.Printf("Profile signed: %s\n", outputPath)
			return nil
		},
	}

	cmd.Flags().StringVarP(&apl, "apl", "a", "", "application profile level")
	cmd.Flags().StringVarP(&bundleName, "bundle-name", "b", "", "bundle name")
	cmd.Flags().StringVarP(&appIdentifier, "app-identifier", "i", "", "application identifier")
	cmd.Flags().StringSliceVarP(&acls, "acls", "l", nil, "allowed acls")
	cmd.Flags().StringSliceVarP(&addAcls, "add-acls", "A", nil, "add acls")
	cmd.Flags().StringSliceVarP(&removeAcls, "remove-acls", "R", nil, "remove acls")
	cmd.Flags().StringVarP(&distributionType, "distribution-type", "d", "", "distribution type")
	cmd.Flags().StringVarP(&hapPath, "hap-path", "H", "", "path to hap file")
	cmd.Flags().StringVarP(&moduleJSONPath, "module-json-path", "M", "", "path to module.json")
	cmd.Flags().StringVarP(&output, "output", "o", "", "output path of the signed profile")
	cmd.Flags().StringVarP(&profileType, "type", "t", "", "profile type, debug or release")
	cmd.Flags().StringSliceVarP(&insertPerms, "insert-perms", "I", nil, "insert permissions to hap")
	cmd.Flags().BoolVarP(&dump, "dump", "D", false, "dump profile from hap file")
	cmd.Flags().StringVar(&zipAlign, "zipalign", "", "path to zipalign executable")

	return cmd
}

func signHapCmd() *cobra.Command {
	var (
		profilePath         string
		output              string
		outputSignedProfile string
		dump                bool
		apl                 string
		bundleName          string
		appIdentifier       string
		acls                []string
		addAcls             []string
		removeAcls          []string
		distributionType    string
		moduleJSONPath      string
		profileType         string
		insertPerms         []string
		zipAlign            string
	)

	cmd := &cobra.Command{
		Use:   "hap <hap_path>",
		Short: "Sign a HAP file",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			hapPath := args[0]
			cfg := DefaultAutoSignConfig()

			if profilePath == "" && !dump {
				return fmt.Errorf("--profile-path or --dump must be set for signing hap")
			}

			outputPath := output
			if outputPath == "" {
				outputPath = replaceExt(hapPath, ".signed.hap")
			}

			signedProfilePath := outputSignedProfile
			cleanSignedProfile := false
			if signedProfilePath == "" {
				signedProfilePath = replaceExt(hapPath, ".temp.p7b")
				cleanSignedProfile = true
			}

			cleanProfilePath := false
			if profilePath == "" {
				profilePath = replaceExt(hapPath, ".temp.json")
				dump = false
				if _, err := dumpProfile(hapPath, profilePath, "", "", false); err != nil {
					return err
				}
				cleanProfilePath = true
			}

			appCert, err := loadAppCertPEM(cfg.AppCertFile)
			if err != nil {
				return err
			}

			if dump || apl != "" || bundleName != "" || appIdentifier != "" ||
				acls != nil || addAcls != nil || removeAcls != nil ||
				distributionType != "" || moduleJSONPath != "" ||
				profileType != "" || insertPerms != nil {

				profileData, err := os.ReadFile(profilePath)
				if err != nil {
					return fmt.Errorf("failed to read profile: %w", err)
				}
				var profile Profile
				if err := json.Unmarshal(profileData, &profile); err != nil {
					return fmt.Errorf("failed to parse profile: %w", err)
				}

				if insertPerms != nil && len(insertPerms) > 0 {
					mappedPerms, err := MapPermissionList(insertPerms)
					if err != nil {
						return err
					}
					if err := InsertPermsToHap(hapPath, mappedPerms, zipAlign); err != nil {
						return err
					}
				}

				mappedAcls, err := MapPermissionList(acls)
				if err != nil {
					return err
				}
				mappedAddAcls, err := MapPermissionList(addAcls)
				if err != nil {
					return err
				}
				mappedRemoveAcls, err := MapPermissionList(removeAcls)
				if err != nil {
					return err
				}

				adjProfile, err := AdjustProfile(&profile, apl, bundleName, appIdentifier,
					mappedAcls, mappedAddAcls, mappedRemoveAcls, distributionType,
					hapPath, moduleJSONPath, profileType)
				if err != nil {
					return err
				}
				alignProfileAppCert(adjProfile, appCert)

				data, err := json.MarshalIndent(adjProfile, "", "    ")
				if err != nil {
					return fmt.Errorf("failed to marshal profile: %w", err)
				}
				if err := os.WriteFile(profilePath, data, 0644); err != nil {
					return fmt.Errorf("failed to write adjusted profile: %w", err)
				}
			}

			signProfilePath, cleanupSignProfile, err := alignedProfileFile(profilePath, appCert)
			if err != nil {
				return err
			}
			defer cleanupSignProfile()

			fmt.Println("Signing profile...")
			if err := signProfileWithConfig(signProfilePath, signedProfilePath, cfg); err != nil {
				return err
			}

			fmt.Println("Signing HAP...")
			if err := signAppWithConfig(hapPath, signedProfilePath, outputPath, cfg); err != nil {
				return err
			}

			if cleanProfilePath {
				os.Remove(profilePath)
			}
			if cleanSignedProfile {
				os.Remove(signedProfilePath)
			}

			fmt.Printf("HAP signed: %s\n", outputPath)
			return nil
		},
	}

	cmd.Flags().StringVarP(&profilePath, "profile-path", "P", "", "path to profile file")
	cmd.Flags().StringVarP(&output, "output", "o", "", "output path of the signed hap")
	cmd.Flags().StringVarP(&outputSignedProfile, "output-signed-profile", "O", "", "output path of the signed profile")
	cmd.Flags().BoolVarP(&dump, "dump", "D", false, "dump profile from hap file")
	cmd.Flags().StringVarP(&apl, "apl", "a", "", "application profile level")
	cmd.Flags().StringVarP(&bundleName, "bundle-name", "b", "", "bundle name")
	cmd.Flags().StringVarP(&appIdentifier, "app-identifier", "i", "", "application identifier")
	cmd.Flags().StringSliceVarP(&acls, "acls", "l", nil, "allowed acls")
	cmd.Flags().StringSliceVarP(&addAcls, "add-acls", "A", nil, "add acls")
	cmd.Flags().StringSliceVarP(&removeAcls, "remove-acls", "R", nil, "remove acls")
	cmd.Flags().StringVarP(&distributionType, "distribution-type", "d", "", "distribution type")
	cmd.Flags().StringVarP(&moduleJSONPath, "module-json-path", "M", "", "path to module.json")
	cmd.Flags().StringVarP(&profileType, "type", "t", "", "profile type, debug or release")
	cmd.Flags().StringSliceVarP(&insertPerms, "insert-perms", "I", nil, "insert permissions to hap")
	cmd.Flags().StringVar(&zipAlign, "zipalign", "", "path to zipalign executable")

	return cmd
}
