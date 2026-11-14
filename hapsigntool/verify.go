package hapsigntool

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"os"

	pkcs7 "go.mozilla.org/pkcs7"
)

// AppVerifyResult is returned by VerifyAppFile.
type AppVerifyResult struct {
	ProfileContent []byte
	ProfileP7B     []byte
	Certificates   []*x509.Certificate
	HasCodeSign    bool
	NativeLibs     []string
}

// VerifyAppFile verifies the HAP signing block, the embedded profile and,
// when present, the code-signing property block.
func VerifyAppFile(path string) (*AppVerifyResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	eocdStart, err := findEOCD(data)
	if err != nil {
		return nil, err
	}
	cdOffset := int64(binary.LittleEndian.Uint32(data[eocdStart+16:]))
	block, err := findSignatureBlock(data)
	if err != nil {
		return nil, err
	}
	blockStart := block.start
	p7, err := verifyCMS(block.sig, nil)
	if err != nil {
		return nil, fmt.Errorf("verify app signature: %w", err)
	}
	// Reconstruct the EOCD as it was before the signing block was inserted.
	eocd := append([]byte(nil), data[eocdStart:]...)
	binary.LittleEndian.PutUint32(eocd[16:], uint32(blockStart))
	regions := [][]byte{data[:blockStart], data[cdOffset:eocdStart], eocd}
	digest := computeContentDigest(regions, block.blocks)
	expected := encodeDigestPairs(digest)
	if !bytes.Equal(p7.Content, expected) {
		return nil, fmt.Errorf("app content digest mismatch")
	}
	res := &AppVerifyResult{}
	// Profile block.
	for _, ob := range block.blocks {
		if ob.typ != optionalBlockProfile {
			continue
		}
		pp, err := verifyCMS(ob.value, nil)
		if err != nil {
			return nil, fmt.Errorf("verify profile: %w", err)
		}
		chain, err := NormalizeChain(pp.Certificates, nil)
		if err != nil {
			return nil, err
		}
		if err := verifyChainSignatures(chain); err != nil {
			return nil, err
		}
		res.ProfileContent = pp.Content
		res.ProfileP7B = ob.value
		res.Certificates = chain
	}
	if res.ProfileContent == nil {
		return nil, fmt.Errorf("no profile block in HAP")
	}
	// Code signing property block.
	for _, ob := range block.blocks {
		if ob.typ != optionalBlockProperty {
			continue
		}
		names, err := verifyCodeSignProperty(ob.value, data)
		if err != nil {
			return nil, fmt.Errorf("verify code sign: %w", err)
		}
		res.HasCodeSign = true
		res.NativeLibs = names
		break
	}
	return res, nil
}

func verifyCodeSignProperty(value, hapData []byte) ([]string, error) {
	if len(value) < 12 {
		return nil, fmt.Errorf("property block too short")
	}
	typ := binary.LittleEndian.Uint32(value[0:])
	length := int(binary.LittleEndian.Uint32(value[4:]))
	if typ != 0x30000001 || length < 0 || 12+length > len(value) {
		return nil, fmt.Errorf("invalid code sign block header")
	}
	csb := value[12 : 12+length]
	if len(csb) < codeSignHeaderSize {
		return nil, fmt.Errorf("code sign block too short")
	}
	magic := binary.LittleEndian.Uint64(csb[0:])
	version := binary.LittleEndian.Uint32(csb[8:])
	blockSize := int(binary.LittleEndian.Uint32(csb[12:]))
	segNum := int(binary.LittleEndian.Uint32(csb[16:]))
	flags := binary.LittleEndian.Uint32(csb[20:])
	if magic != codeSignBlockMagic || version != uint32(codeSignVersion) || blockSize != len(csb) {
		return nil, fmt.Errorf("invalid code sign block header")
	}
	if segNum < 0 || segNum > 16 {
		return nil, fmt.Errorf("invalid segment count")
	}
	segments := make(map[uint32][]byte)
	for i := 0; i < segNum; i++ {
		p := codeSignHeaderSize + i*segmentHeaderSize
		if p+12 > len(csb) {
			return nil, fmt.Errorf("segment header out of range")
		}
		t := binary.LittleEndian.Uint32(csb[p:])
		o := int(binary.LittleEndian.Uint32(csb[p+4:]))
		s := int(binary.LittleEndian.Uint32(csb[p+8:]))
		if o < 0 || s < 0 || o+s > len(csb) {
			return nil, fmt.Errorf("segment out of range")
		}
		segments[t] = csb[o : o+s]
	}
	hapSeg, ok := segments[uint32(segmentHAPMeta)]
	if !ok || len(hapSeg) < 4 {
		return nil, fmt.Errorf("missing HAP meta segment")
	}
	if binary.LittleEndian.Uint32(hapSeg[0:]) != hapInfoMagic {
		return nil, fmt.Errorf("invalid HAP meta magic")
	}
	si, err := parseSignInfo(hapSeg[4:])
	if err != nil {
		return nil, err
	}
	dataSize := si.dataSize
	if dataSize <= 0 || dataSize > int64(len(hapData)) {
		return nil, fmt.Errorf("invalid code sign data size")
	}
	var treeOffset int64
	var treeSize int64
	var root []byte
	var pageMapOffset, pageMapSize int64
	for _, ext := range si.extensions {
		if len(ext) < 8 {
			continue
		}
		switch binary.LittleEndian.Uint32(ext[0:]) {
		case uint32(extensionMerkleTree):
			treeSize = int64(binary.LittleEndian.Uint64(ext[8:]))
			treeOffset = int64(binary.LittleEndian.Uint64(ext[16:]))
			root = ext[24:88]
		case uint32(extensionPageInfo):
			pageMapOffset = int64(binary.LittleEndian.Uint64(ext[8:]))
			pageMapSize = int64(binary.LittleEndian.Uint64(ext[16:]))
		}
	}
	var pi *pageInfoExt
	if pageMapSize > 0 {
		pi = &pageInfoExt{mapOffset: pageMapOffset, mapSize: pageMapSize}
	}
	fv := generateFsVerity(hapData[:dataSize], treeOffset, pi)
	if treeSize != int64(len(fv.tree)) {
		return nil, fmt.Errorf("merkle tree size mismatch")
	}
	if len(root) < len(fv.rootHash) || !bytes.Equal(root[:len(fv.rootHash)], fv.rootHash) {
		return nil, fmt.Errorf("merkle tree root mismatch")
	}
	if err := verifyDetachedCMS(si.signature, fv.digestV1); err != nil {
		return nil, fmt.Errorf("HAP fs-verity signature: %w", err)
	}
	// Native libs.
	nativeSeg := segments[uint32(segmentNativeLib)]
	var names []string
	if len(nativeSeg) >= 12 {
		if binary.LittleEndian.Uint32(nativeSeg[0:]) != uint32(nativeLibInfoMagic) {
			return nil, fmt.Errorf("invalid native lib segment magic")
		}
		count := int(binary.LittleEndian.Uint32(nativeSeg[8:]))
		if count < 0 || count > 1<<20 {
			return nil, fmt.Errorf("invalid native lib count")
		}
		for i := 0; i < count; i++ {
			p := 12 + i*nativePosSize
			if p+16 > len(nativeSeg) {
				return nil, fmt.Errorf("native lib position out of range")
			}
			nameOff := int(binary.LittleEndian.Uint32(nativeSeg[p:]))
			nameLen := int(binary.LittleEndian.Uint32(nativeSeg[p+4:]))
			signOff := int(binary.LittleEndian.Uint32(nativeSeg[p+8:]))
			signLen := int(binary.LittleEndian.Uint32(nativeSeg[p+12:]))
			if nameOff+nameLen > len(nativeSeg) || signOff+signLen > len(nativeSeg) {
				return nil, fmt.Errorf("native lib entry out of range")
			}
			name := string(nativeSeg[nameOff : nameOff+nameLen])
			names = append(names, name)
			libSI, err := parseSignInfo(nativeSeg[signOff : signOff+signLen])
			if err != nil {
				return nil, err
			}
			libData, err := readHapEntry(hapData, name)
			if err != nil {
				return nil, err
			}
			if int64(len(libData)) != libSI.dataSize {
				return nil, fmt.Errorf("%s: data size mismatch", name)
			}
			libFV := generateFsVerity(libData, 0, nil)
			if err := verifyDetachedCMS(libSI.signature, libFV.digestV1); err != nil {
				return nil, fmt.Errorf("%s: fs-verity signature: %w", name, err)
			}
		}
	}
	_ = flags
	return names, nil
}

type parsedSignInfo struct {
	saltSize   int32
	flags      int32
	dataSize   int64
	signature  []byte
	extensions [][]byte
}

func parseSignInfo(b []byte) (*parsedSignInfo, error) {
	if len(b) < hapSignInfoBaseSize {
		return nil, fmt.Errorf("sign info too short")
	}
	si := &parsedSignInfo{
		saltSize:  int32(binary.LittleEndian.Uint32(b[0:])),
		flags:     int32(binary.LittleEndian.Uint32(b[8:])),
		dataSize:  int64(binary.LittleEndian.Uint64(b[12:])),
		signature: nil,
	}
	sigSize := int(binary.LittleEndian.Uint32(b[4:]))
	extNum := int(binary.LittleEndian.Uint32(b[52:]))
	extOffset := int(binary.LittleEndian.Uint32(b[56:]))
	if sigSize < 0 || hapSignInfoBaseSize+sigSize > len(b) {
		return nil, fmt.Errorf("invalid signature size")
	}
	si.signature = b[hapSignInfoBaseSize : hapSignInfoBaseSize+sigSize]
	if extOffset < 0 || extOffset > len(b) {
		return nil, fmt.Errorf("invalid extension offset")
	}
	off := extOffset
	for i := 0; i < extNum; i++ {
		if off+8 > len(b) {
			return nil, fmt.Errorf("extension out of range")
		}
		size := int(binary.LittleEndian.Uint32(b[off+4:]))
		if size < 0 || off+8+size > len(b) {
			return nil, fmt.Errorf("extension out of range")
		}
		si.extensions = append(si.extensions, b[off:off+8+size])
		off += 8 + size
	}
	return si, nil
}

func verifyDetachedCMS(signature, content []byte) error {
	p7, err := pkcs7.Parse(signature)
	if err != nil {
		return err
	}
	p7.Content = content
	return p7.Verify()
}

func readHapEntry(hapData []byte, name string) ([]byte, error) {
	entries, err := loadZipBytes(hapData)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.name == name {
			return readEntryData(e)
		}
	}
	return nil, fmt.Errorf("entry %s not found", name)
}

// findSignatureBlock locates and parses the signing block before the ZIP
// central directory.
func findSignatureBlock(data []byte) (*parsedSignBlock, error) {
	eocd, err := findEOCD(data)
	if err != nil {
		return nil, err
	}
	cdOffset := int64(binary.LittleEndian.Uint32(data[eocd+16:]))
	if cdOffset < 32 || cdOffset > int64(len(data)) {
		return nil, fmt.Errorf("invalid central directory offset")
	}
	count := int(binary.LittleEndian.Uint32(data[cdOffset-32:]))
	size := int64(binary.LittleEndian.Uint64(data[cdOffset-28:]))
	magic := data[cdOffset-20 : cdOffset-4]
	version := binary.LittleEndian.Uint32(data[cdOffset-4:])
	if count <= 0 || count > 64 || !isHapMagic(magic) || (version != 2 && version != 3) {
		return nil, fmt.Errorf("HAP signature block not found")
	}
	start := cdOffset - size
	if start < 0 || size < 32 {
		return nil, fmt.Errorf("HAP signature block out of range")
	}
	blocks, sig, err := parseSigningBlock(data[start:cdOffset])
	if err != nil {
		return nil, err
	}
	return &parsedSignBlock{blocks: blocks, sig: sig, start: start, end: cdOffset}, nil
}

func parseSigningBlock(b []byte) ([]optionalBlock, []byte, error) {
	if len(b) < 32 {
		return nil, nil, fmt.Errorf("signing block too short")
	}
	count := int(binary.LittleEndian.Uint32(b[len(b)-32:]))
	if count <= 0 || count > 64 {
		return nil, nil, fmt.Errorf("invalid block count")
	}
	headerLen := 12 * count
	if headerLen+32 > len(b) {
		return nil, nil, fmt.Errorf("invalid signing block header")
	}
	var blocks []optionalBlock
	var sig []byte
	for i := 0; i < count; i++ {
		p := i * 12
		typ := binary.LittleEndian.Uint32(b[p:])
		length := int(binary.LittleEndian.Uint32(b[p+4:]))
		offset := int(binary.LittleEndian.Uint32(b[p+8:]))
		if offset < 0 || length < 0 || offset+length > len(b)-32 {
			return nil, nil, fmt.Errorf("optional block out of range")
		}
		value := b[offset : offset+length]
		if typ == optionalBlockSignature {
			sig = value
		} else {
			blocks = append(blocks, optionalBlock{typ: typ, value: value})
		}
	}
	if len(sig) == 0 {
		return nil, nil, fmt.Errorf("missing signature scheme block")
	}
	return blocks, sig, nil
}
