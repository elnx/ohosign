package hapsigntool

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"

	pkcs7 "go.mozilla.org/pkcs7"
)

const (
	codeSignBlockMagic   uint64 = 0xE046C8C65389FCCD
	codeSignVersion      int32  = 1
	codeSignHeaderSize          = 32
	codeSignSegmentCount        = 3
	segmentHeaderSize           = 12
	segmentFSVerity      int32  = 1
	segmentHAPMeta       int32  = 2
	segmentNativeLib     int32  = 3
	fsVerityInfoMagic    int32  = 0x1E3831AB
	hapInfoMagic         uint32 = 0xC1B5CC66
	nativeLibInfoMagic   int32  = 0x0ED2E720
	nativePosSize               = 16
	hapSignInfoBaseSize         = 60
	signInfoSaltSize            = 32
	signInfoAlign               = 4
	extensionMerkleTree  int32  = 1
	extensionPageInfo    int32  = 2
	merkleExtensionSize  int32  = 80
	ownerAttrOID                = "1.3.6.1.4.1.2011.2.376.1.4.1"
)

type pageInfoExt struct {
	mapOffset int64
	mapSize   int64
	signature []byte
}

type signInfo struct {
	saltSize        int32
	flags           int32
	dataSize        int64
	signature       []byte
	extensions      [][]byte
	extensionOffset int32
}

func newSignInfo(flags int32, dataSize int64, signature []byte, extensions ...[]byte) *signInfo {
	si := &signInfo{
		saltSize:   0,
		flags:      flags,
		dataSize:   dataSize,
		signature:  signature,
		extensions: extensions,
	}
	pad := (signInfoAlign - len(signature)%signInfoAlign) % signInfoAlign
	si.extensionOffset = int32(hapSignInfoBaseSize + len(signature) + pad)
	return si
}

func (si *signInfo) bytes() []byte {
	pad := (signInfoAlign - len(si.signature)%signInfoAlign) % signInfoAlign
	size := hapSignInfoBaseSize + len(si.signature) + pad
	for _, ext := range si.extensions {
		size += len(ext)
	}
	b := make([]byte, size)
	binary.LittleEndian.PutUint32(b[0:], uint32(si.saltSize))
	binary.LittleEndian.PutUint32(b[4:], uint32(len(si.signature)))
	binary.LittleEndian.PutUint32(b[8:], uint32(si.flags))
	binary.LittleEndian.PutUint64(b[12:], uint64(si.dataSize))
	// salt (32 zero bytes) at 20:52
	binary.LittleEndian.PutUint32(b[52:], uint32(len(si.extensions)))
	binary.LittleEndian.PutUint32(b[56:], uint32(si.extensionOffset))
	off := hapSignInfoBaseSize
	copy(b[off:], si.signature)
	off += len(si.signature) + pad
	for _, ext := range si.extensions {
		copy(b[off:], ext)
		off += len(ext)
	}
	return b
}

func merkleTreeExtensionBytes(treeSize, treeOffset int64, root []byte) []byte {
	b := make([]byte, 8+merkleExtensionSize)
	binary.LittleEndian.PutUint32(b[0:], uint32(extensionMerkleTree))
	binary.LittleEndian.PutUint32(b[4:], uint32(merkleExtensionSize))
	binary.LittleEndian.PutUint64(b[8:], uint64(treeSize))
	binary.LittleEndian.PutUint64(b[16:], uint64(treeOffset))
	copy(b[24:88], root)
	return b
}

func pageInfoExtensionBytes(pi *pageInfoExt) []byte {
	pad := (signInfoAlign - len(pi.signature)%signInfoAlign) % signInfoAlign
	dataSize := 24 + len(pi.signature) + pad
	b := make([]byte, 8+dataSize)
	binary.LittleEndian.PutUint32(b[0:], uint32(extensionPageInfo))
	binary.LittleEndian.PutUint32(b[4:], uint32(dataSize))
	binary.LittleEndian.PutUint64(b[8:], uint64(pi.mapOffset))
	binary.LittleEndian.PutUint64(b[16:], uint64(pi.mapSize))
	b[24] = 4 // unit size
	binary.LittleEndian.PutUint32(b[28:], uint32(len(pi.signature)))
	copy(b[32:], pi.signature)
	return b
}

func fsVerityInfoSegmentBytes() []byte {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint32(b[0:], uint32(fsVerityInfoMagic))
	b[4] = 1  // version
	b[5] = 1  // SHA-256
	b[6] = 12 // log2 page size
	return b
}

func hapInfoSegmentBytes(si *signInfo) []byte {
	body := si.bytes()
	b := make([]byte, 4+len(body))
	binary.LittleEndian.PutUint32(b[0:], uint32(hapInfoMagic))
	copy(b[4:], body)
	return b
}

type nativeSignInput struct {
	name string
	data []byte
}

func nativeLibInfoSegmentBytes(items []nativeSignInput, signInfos []*signInfo) []byte {
	n := len(items)
	nameBase := 12 + n*nativePosSize
	var names []byte
	for _, it := range items {
		names = append(names, it.name...)
	}
	pad := (4 - len(names)%4) % 4
	signBase := nameBase + len(names) + pad
	var signs []byte
	offsets := make([]int, n)
	for i, si := range signInfos {
		offsets[i] = len(signs)
		signs = append(signs, si.bytes()...)
	}
	segSize := signBase + len(signs)
	b := make([]byte, segSize)
	binary.LittleEndian.PutUint32(b[0:], uint32(nativeLibInfoMagic))
	binary.LittleEndian.PutUint32(b[4:], uint32(segSize))
	binary.LittleEndian.PutUint32(b[8:], uint32(n))
	nameOff := 0
	for i, it := range items {
		p := 12 + i*nativePosSize
		binary.LittleEndian.PutUint32(b[p:], uint32(nameBase+nameOff))
		binary.LittleEndian.PutUint32(b[p+4:], uint32(len(it.name)))
		binary.LittleEndian.PutUint32(b[p+8:], uint32(signBase+offsets[i]))
		binary.LittleEndian.PutUint32(b[p+12:], uint32(len(signInfos[i].bytes())))
		nameOff += len(it.name)
	}
	copy(b[nameBase:], names)
	copy(b[signBase:], signs)
	return b
}

// signDetached creates a detached CMS signature over content, with the
// OpenHarmony owner-id attribute used by code signing.
func signDetached(content []byte, chain []*x509.Certificate, key crypto.Signer, signAlg, ownerID string) ([]byte, error) {
	oid, _, err := digestOIDForSignAlg(signAlg)
	if err != nil {
		return nil, err
	}
	normalized, err := NormalizeChain(chain, key.Public())
	if err != nil {
		return nil, err
	}
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, err
	}
	sd.SetDigestAlgorithm(oid)
	var extra []pkcs7.Attribute
	if ownerID != "" {
		extra = append(extra, pkcs7.Attribute{
			Type:  asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 2011, 2, 376, 1, 4, 1},
			Value: asn1.RawValue{Class: 0, Tag: asn1.TagUTF8String, Bytes: []byte(ownerID)},
		})
	}
	if err := sd.AddSignerChain(normalized[0], key, normalized[1:], pkcs7.SignerInfoConfig{
		ExtraSignedAttributes: extra,
	}); err != nil {
		return nil, err
	}
	sd.Detach()
	return sd.Finish()
}

type codeSignBuildInput struct {
	codeSignBlockOffset int64
	hapData             []byte // first dataSize bytes of the HAP
	hapDataSize         int64
	bitmap              []byte
	bitmapOffset        int64
	native              []nativeSignInput
	chain               []*x509.Certificate
	key                 crypto.Signer
	signAlg             string
	ownerID             string
}

// buildCodeSignBlock assembles the property block payload (without the outer
// optional-block header) and returns the block plus its merkle-tree offset.
func buildCodeSignBlock(in codeSignBuildInput) ([]byte, int64, error) {
	sizeWithout := int64(codeSignHeaderSize + codeSignSegmentCount*segmentHeaderSize)
	residual := (in.codeSignBlockOffset + sizeWithout) % pageSize4K
	padding := int64(0)
	if residual != 0 {
		padding = pageSize4K - residual
	}
	treeOffset := in.codeSignBlockOffset + sizeWithout + padding

	var pi *pageInfoExt
	if len(in.bitmap) > 0 {
		pi = &pageInfoExt{
			mapOffset: in.bitmapOffset,
			mapSize:   in.bitmapOffset / pageSize4K * 4,
		}
	}
	fv := generateFsVerity(in.hapData[:in.hapDataSize], treeOffset, pi)
	sig, err := signDetached(fv.digestV1, in.chain, in.key, in.signAlg, in.ownerID)
	if err != nil {
		return nil, 0, err
	}
	var exts [][]byte
	exts = append(exts, merkleTreeExtensionBytes(int64(len(fv.tree)), treeOffset, fv.rootHash))
	if pi != nil {
		sigV2, err := signDetached(fv.digestV2, in.chain, in.key, in.signAlg, in.ownerID)
		if err != nil {
			return nil, 0, err
		}
		pi.signature = sigV2
		exts = append(exts, pageInfoExtensionBytes(pi))
	}
	hapSign := newSignInfo(1, in.hapDataSize, sig, exts...)
	hapSeg := hapInfoSegmentBytes(hapSign)

	nativeInfos := make([]*signInfo, 0, len(in.native))
	for _, n := range in.native {
		nfv := generateFsVerity(n.data, 0, nil)
		nsig, err := signDetached(nfv.digestV1, in.chain, in.key, in.signAlg, in.ownerID)
		if err != nil {
			return nil, 0, err
		}
		nativeInfos = append(nativeInfos, newSignInfo(0, int64(len(n.data)), nsig))
	}
	nativeSeg := nativeLibInfoSegmentBytes(in.native, nativeInfos)

	flags := int32(1)
	if len(in.native) > 0 {
		flags |= 2
	}
	dataStart := sizeWithout + padding
	segStart := dataStart + int64(len(fv.tree))
	blockSize := segStart + 64 + int64(len(hapSeg)) + int64(len(nativeSeg))
	b := make([]byte, blockSize)
	binary.LittleEndian.PutUint64(b[0:], uint64(codeSignBlockMagic))
	binary.LittleEndian.PutUint32(b[8:], uint32(codeSignVersion))
	binary.LittleEndian.PutUint32(b[12:], uint32(blockSize))
	binary.LittleEndian.PutUint32(b[16:], codeSignSegmentCount)
	binary.LittleEndian.PutUint32(b[20:], uint32(flags))
	// reserved 24:32
	writeSegmentHeader := func(idx int, typ int32, offset, size int32) {
		p := codeSignHeaderSize + idx*segmentHeaderSize
		binary.LittleEndian.PutUint32(b[p:], uint32(typ))
		binary.LittleEndian.PutUint32(b[p+4:], uint32(offset))
		binary.LittleEndian.PutUint32(b[p+8:], uint32(size))
	}
	writeSegmentHeader(0, segmentFSVerity, int32(segStart), 64)
	writeSegmentHeader(1, segmentHAPMeta, int32(segStart+64), int32(len(hapSeg)))
	writeSegmentHeader(2, segmentNativeLib, int32(segStart+64+int64(len(hapSeg))), int32(len(nativeSeg)))
	copy(b[dataStart:], fv.tree)
	off := segStart
	copy(b[off:], fsVerityInfoSegmentBytes())
	off += 64
	copy(b[off:], hapSeg)
	off += int64(len(hapSeg))
	copy(b[off:], nativeSeg)
	return b, treeOffset, nil
}

func codeSignOptionalBlock(codeSignBlock []byte, codeSignOffset int64) []byte {
	b := make([]byte, 12+len(codeSignBlock))
	binary.LittleEndian.PutUint32(b[0:], 0x30000001) // HAP_CODE_SIGN_BLOCK_ID
	binary.LittleEndian.PutUint32(b[4:], uint32(len(codeSignBlock)))
	binary.LittleEndian.PutUint32(b[8:], uint32(codeSignOffset))
	copy(b[12:], codeSignBlock)
	return b
}

const permissionSignBlockMagic uint64 = 0x28e2450f93036a7d

// buildPermissionSigningBytes assembles the permission signing payload:
// [magic][alg][digestLen][count][type+digest...][sigLen][signature].
func buildPermissionSigningBytes(profileJSON, codeSignBlock, moduleJSON, shareFile []byte,
	key crypto.Signer, signAlg string) ([]byte, error) {
	_, h, err := digestOIDForSignAlg(signAlg)
	if err != nil {
		return nil, err
	}
	type item struct {
		typ    uint32
		digest []byte
	}
	items := []item{
		{typ: 1, digest: digestBytes(profileJSON, h)},
		{typ: 2, digest: digestBytes(moduleJSON, h)},
	}
	if len(codeSignBlock) > 0 {
		items = append(items, item{typ: 3, digest: digestBytes(codeSignBlock, h)})
	}
	if len(shareFile) > 0 {
		items = append(items, item{typ: 4, digest: digestBytes(shareFile, h)})
	}
	var digests []byte
	for _, it := range items {
		var typ [4]byte
		binary.LittleEndian.PutUint32(typ[:], it.typ)
		digests = append(digests, typ[:]...)
		digests = append(digests, it.digest...)
	}
	block := make([]byte, 18+len(digests))
	binary.LittleEndian.PutUint64(block[0:], permissionSignBlockMagic)
	binary.LittleEndian.PutUint32(block[8:], 0x201)
	binary.LittleEndian.PutUint32(block[12:], uint32(len(digests)))
	binary.LittleEndian.PutUint16(block[16:], uint16(len(items)))
	copy(block[18:], digests)
	sig, err := key.Sign(nil, digestBytes(block, h), h)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(block)+4+len(sig))
	copy(out, block)
	binary.LittleEndian.PutUint32(out[len(block):], uint32(len(sig)))
	copy(out[len(block)+4:], sig)
	return out, nil
}

func permissionOptionalValue(codeSignValue, permissionBytes []byte) []byte {
	inner := make([]byte, 12+len(permissionBytes))
	binary.LittleEndian.PutUint32(inner[0:], 0x30000002)
	binary.LittleEndian.PutUint32(inner[4:], uint32(len(permissionBytes)))
	binary.LittleEndian.PutUint32(inner[8:], uint32(12+len(codeSignValue)))
	copy(inner[12:], permissionBytes)
	return append(append([]byte(nil), codeSignValue...), inner...)
}
