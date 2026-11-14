package hapsigntool

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

const (
	optionalBlockProfile   = 0x20000002
	optionalBlockProperty  = 0x20000003
	optionalBlockSignature = 0x20000000
	defaultCompatibleAPI   = 9
	chunkSize              = 1024 * 1024
)

// SignAppOptions mirrors hap-sign-tool's sign-app arguments.
type SignAppOptions struct {
	Mode              string
	KeyAlias          string
	KeyPwd            string
	AppCertFile       string
	ProfileFile       string
	InFile            string
	OutFile           string
	SignAlg           string
	KeystoreFile      string
	KeystorePwd       string
	SignCode          bool
	CompatibleVersion int
	PermSign          bool
}

type optionalBlock struct {
	typ   uint32
	value []byte
}

// SignApp signs a HAP/HSP zip. It mirrors hap-sign-tool's sign-app flow:
// reorder and align entries, build the code-signing property block, digest the
// zip sections, and append a HAP signature block.
func SignApp(o SignAppOptions) error {
	if o.Mode != "" && o.Mode != "localSign" {
		return fmt.Errorf("unsupported mode %q (only localSign is available)", o.Mode)
	}
	compatible := o.CompatibleVersion
	if compatible == 0 {
		compatible = defaultCompatibleAPI
	}
	entries, _, err := loadZip(o.InFile)
	if err != nil {
		return err
	}
	profileData, err := os.ReadFile(o.ProfileFile)
	if err != nil {
		return err
	}
	profileP7, err := verifyCMS(profileData, nil)
	if err != nil {
		return fmt.Errorf("verify profile: %w", err)
	}
	appCerts, err := ParseCertFile(o.AppCertFile)
	if err != nil {
		return err
	}
	ks, err := OpenKeyStore(o.KeystoreFile, o.KeystorePwd)
	if err != nil {
		return err
	}
	key, err := ks.Signer(o.KeyAlias, o.KeyPwd)
	if err != nil {
		return err
	}
	chain, err := NormalizeChain(appCerts, key.Public())
	if err != nil {
		return err
	}
	if err := checkProfileCertMatch(profileP7.Content, chain[0]); err != nil {
		return err
	}

	sortZipEntries(entries)
	layoutZip(entries, 0)
	if o.SignCode {
		firstOff := firstNonRunnableOffset(entries)
		bitmap, err := generatePageInfo(entries, firstOff)
		if err != nil {
			return err
		}
		if len(bitmap) > 0 {
			var existing *zipEntry
			for _, e := range entries {
				if e.isBitmap {
					existing = e
					break
				}
			}
			if existing == nil {
				existing = &zipEntry{name: bitmapName, method: 0, isBitmap: true}
				entries = append(entries, existing)
			}
			existing.crc = crc32Sum(bitmap)
			existing.compSize = uint64(len(bitmap))
			existing.uncompSize = uint64(len(bitmap))
			existing.raw = bitmap
			sortZipEntries(entries)
			layoutZip(entries, 0)
		}
	}
	data, cd, eocd, cdOffset, err := writeZip(entries)
	if err != nil {
		return err
	}
	dataSize := int64(0)
	var bitmapOffset int64
	for _, e := range entries {
		if e.isBitmap {
			bitmapOffset = int64(e.dataOffset)
			break
		}
	}
	if o.SignCode {
		dataSize = firstNonRunnableOffset(entries)
		if dataSize <= 0 || dataSize%pageSize4K != 0 {
			return fmt.Errorf("invalid code signing data size %d (must be 4K aligned)", dataSize)
		}
	}

	blocks := []optionalBlock{{typ: optionalBlockProfile, value: profileData}}
	if o.SignCode {
		var native []nativeSignInput
		seen := map[string]bool{}
		for _, e := range entries {
			if e.isBitmap || !isNativeFile(e.name) || seen[e.name] {
				continue
			}
			seen[e.name] = true
			raw, err := readEntryData(e)
			if err != nil {
				return err
			}
			native = append(native, nativeSignInput{name: e.name, data: raw})
		}
		ownerID := signingOwnerID(profileP7.Content)
		codeSignOffset := cdOffset + 12*(int64(len(blocks))+2) + 12
		block, _, err := buildCodeSignBlock(codeSignBuildInput{
			codeSignBlockOffset: codeSignOffset,
			hapData:             data,
			hapDataSize:         dataSize,
			bitmap:              bitmapBytes(entries),
			bitmapOffset:        bitmapOffset,
			native:              native,
			chain:               chain,
			key:                 key,
			signAlg:             o.SignAlg,
			ownerID:             ownerID,
		})
		if err != nil {
			return err
		}
		prop := codeSignOptionalBlock(block, codeSignOffset)
		if o.PermSign {
			moduleJSON, shareFile := findModuleAndShareFile(entries)
			if len(moduleJSON) > 0 {
				perm, err := buildPermissionSigningBytes(profileP7.Content, block, moduleJSON, shareFile, key, o.SignAlg)
				if err != nil {
					return err
				}
				prop = permissionOptionalValue(prop, perm)
			}
		}
		blocks = append([]optionalBlock{{typ: optionalBlockProperty, value: prop}}, blocks...)
	}

	digest := computeContentDigest([][]byte{data, cd, eocd}, blocks)
	sigBlob := encodeDigestPairs(digest)
	sigBlock, err := signCMS(sigBlob, chain, key, o.SignAlg)
	if err != nil {
		return err
	}
	signingBlock := buildHapSigningBlock(blocks, sigBlock, compatible)

	out := make([]byte, 0, len(data)+len(signingBlock)+len(cd)+len(eocd))
	out = append(out, data...)
	out = append(out, signingBlock...)
	out = append(out, cd...)
	newEOCD := append([]byte(nil), eocd...)
	binary.LittleEndian.PutUint32(newEOCD[16:], uint32(cdOffset+int64(len(signingBlock))))
	out = append(out, newEOCD...)
	return os.WriteFile(o.OutFile, out, 0o644)
}

func bitmapBytes(entries []*zipEntry) []byte {
	for _, e := range entries {
		if e.isBitmap {
			return e.raw
		}
	}
	return nil
}

func signingOwnerID(content []byte) string {
	var p struct {
		Type       string `json:"type"`
		BundleInfo struct {
			AppIdentifier string `json:"app-identifier"`
		} `json:"bundle-info"`
	}
	if json.Unmarshal(content, &p) != nil {
		return ""
	}
	if p.Type == "debug" {
		return "DEBUG_LIB_ID"
	}
	return p.BundleInfo.AppIdentifier
}

func checkProfileCertMatch(profileContent []byte, appLeaf *x509.Certificate) error {
	var p struct {
		BundleInfo struct {
			Distribution string `json:"distribution-certificate"`
			Development  string `json:"development-certificate"`
		} `json:"bundle-info"`
	}
	if err := json.Unmarshal(profileContent, &p); err != nil {
		return fmt.Errorf("profile is not valid JSON: %w", err)
	}
	text := p.BundleInfo.Distribution
	if text == "" {
		text = p.BundleInfo.Development
	}
	if text == "" {
		return nil
	}
	certs, err := parseCertText(text)
	if err != nil || len(certs) == 0 {
		return nil
	}
	for _, c := range certs {
		if publicKeysEqual(c.PublicKey, appLeaf.PublicKey) {
			return nil
		}
	}
	return fmt.Errorf("profile certificate does not match appCertFile")
}

func parseCertText(text string) ([]*x509.Certificate, error) {
	if strings.Contains(text, "BEGIN CERTIFICATE") {
		var certs []*x509.Certificate
		rest := []byte(text)
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err == nil {
				certs = append(certs, c)
			}
		}
		return certs, nil
	}
	raw := strings.TrimSpace(text)
	der, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		der, err = base64.URLEncoding.DecodeString(raw)
	}
	if err != nil {
		der, err = base64.RawURLEncoding.DecodeString(raw)
	}
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return []*x509.Certificate{c}, nil
}

func computeContentDigest(contents [][]byte, blocks []optionalBlock) []byte {
	h := sha256.New()
	chunkCount := 0
	for _, content := range contents {
		chunkCount += (len(content) + chunkSize - 1) / chunkSize
	}
	chunkDigests := make([]byte, 0, chunkCount*32)
	for _, content := range contents {
		for off := 0; off < len(content); off += chunkSize {
			end := off + chunkSize
			if end > len(content) {
				end = len(content)
			}
			ch := sha256.New()
			var prefix [5]byte
			prefix[0] = 0xA5
			binary.LittleEndian.PutUint32(prefix[1:], uint32(end-off))
			ch.Write(prefix[:])
			ch.Write(content[off:end])
			chunkDigests = append(chunkDigests, ch.Sum(nil)...)
		}
	}
	var first [5]byte
	first[0] = 0x5A
	binary.LittleEndian.PutUint32(first[1:], uint32(chunkCount))
	h.Write(first[:])
	h.Write(chunkDigests)
	for _, b := range blocks {
		h.Write(b.value)
	}
	return h.Sum(nil)
}

func encodeDigestPairs(digest []byte) []byte {
	// version 2, one block, SHA256withECDSA (0x201)
	b := make([]byte, 8+12+len(digest))
	binary.LittleEndian.PutUint32(b[0:], 2)
	binary.LittleEndian.PutUint32(b[4:], 1)
	binary.LittleEndian.PutUint32(b[8:], uint32(8+len(digest)))
	binary.LittleEndian.PutUint32(b[12:], 0x201)
	binary.LittleEndian.PutUint32(b[16:], uint32(len(digest)))
	copy(b[20:], digest)
	return b
}

func buildHapSigningBlock(blocks []optionalBlock, signatureBlock []byte, compatible int) []byte {
	count := len(blocks) + 1
	valuesSize := len(signatureBlock)
	for _, b := range blocks {
		valuesSize += len(b.value)
	}
	total := 12*count + valuesSize + 4 + 8 + 16 + 4
	b := make([]byte, total)
	valueOffset := 12 * count
	off := valueOffset
	putHeader := func(idx int, typ uint32, length int, offset int) {
		p := idx * 12
		binary.LittleEndian.PutUint32(b[p:], typ)
		binary.LittleEndian.PutUint32(b[p+4:], uint32(length))
		binary.LittleEndian.PutUint32(b[p+8:], uint32(offset))
	}
	for i, block := range blocks {
		putHeader(i, block.typ, len(block.value), off)
		copy(b[off:], block.value)
		off += len(block.value)
	}
	putHeader(len(blocks), optionalBlockSignature, len(signatureBlock), off)
	copy(b[off:], signatureBlock)
	off += len(signatureBlock)
	binary.LittleEndian.PutUint32(b[off:], uint32(count))
	binary.LittleEndian.PutUint64(b[off+4:], uint64(total))
	off += 12
	copy(b[off:], hapSigningMagic(compatible))
	binary.LittleEndian.PutUint32(b[off+16:], uint32(hapSigningVersion(compatible)))
	return b
}

func hapSigningMagic(compatible int) []byte {
	if compatible >= 8 {
		return []byte{0x3c, 'h', 'a', 'p', ' ', 's', 'i', 'g', 'n', ' ', 'b', 'l', 'o', 'c', 'k', '>'}
	}
	return []byte{'H', 'A', 'P', ' ', 'S', 'i', 'g', ' ', 'B', 'l', 'o', 'c', 'k', ' ', '4', '2'}
}

func hapSigningVersion(compatible int) int {
	if compatible >= 8 {
		return 3
	}
	return 2
}

// ReadProfileFromHap extracts the signed profile (.p7b) from a HAP and returns
// its JSON content and the raw PKCS#7 bytes.
func ReadProfileFromHap(hapPath string) (content []byte, p7b []byte, err error) {
	data, err := os.ReadFile(hapPath)
	if err != nil {
		return nil, nil, err
	}
	block, err := findSignatureBlock(data)
	if err != nil {
		return nil, nil, err
	}
	for _, ob := range block.blocks {
		if ob.typ != optionalBlockProfile {
			continue
		}
		p7, err := parseCMS(ob.value)
		if err != nil {
			return nil, nil, err
		}
		return p7.Content, ob.value, nil
	}
	return nil, nil, fmt.Errorf("no profile block in HAP")
}

type parsedSignBlock struct {
	blocks []optionalBlock
	sig    []byte
	start  int64
	end    int64
}

func isHapMagic(b []byte) bool {
	return bytes.Equal(b, hapSigningMagic(8)) || bytes.Equal(b, hapSigningMagic(0))
}

func findModuleAndShareFile(entries []*zipEntry) ([]byte, []byte) {
	var module []byte
	for _, e := range entries {
		if e.name == "module.json" {
			module, _ = readEntryData(e)
			break
		}
	}
	if len(module) == 0 {
		return nil, nil
	}
	var m struct {
		Module struct {
			ShareFiles string `json:"shareFiles"`
		} `json:"module"`
	}
	if json.Unmarshal(module, &m) != nil || m.Module.ShareFiles == "" {
		return module, nil
	}
	path := strings.TrimPrefix(m.Module.ShareFiles, "$profile:")
	full := "resources/base/profile/" + path
	var share []byte
	for _, e := range entries {
		if e.name == full || strings.HasPrefix(e.name, full+".") {
			share, _ = readEntryData(e)
			break
		}
	}
	return module, share
}
