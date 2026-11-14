package hapsigntool

import (
	"crypto/sha256"
	"encoding/binary"
)

const (
	fsVerityPageSize = 4096
	fsVerityHashLen  = 32
)

type fsVerityResult struct {
	digestV1 []byte
	digestV2 []byte
	tree     []byte
	rootHash []byte
}

// generateFsVerity computes the OpenHarmony fs-verity Merkle tree and the
// framed digest used for code signing.
func generateFsVerity(data []byte, treeOffset int64, pageInfo *pageInfoExt) *fsVerityResult {
	tree, root := buildMerkleTree(data)
	r := &fsVerityResult{tree: tree, rootHash: root}
	desc := fsVerityDescriptor(dataSizeOf(data), root, treeOffset, false, 0, 0)
	r.digestV1 = fsVerityDigest(desc)
	if pageInfo != nil && treeOffset != 0 {
		descV2 := fsVerityDescriptor(dataSizeOf(data), root, treeOffset, true,
			pageInfo.mapOffset, pageInfo.mapSize)
		r.digestV2 = fsVerityDigest(descV2)
	}
	return r
}

func dataSizeOf(b []byte) int64 { return int64(len(b)) }

// buildMerkleTree follows hapsigntool's level layout: data is hashed in 4096-byte
// pages, each hash level is padded to a full page, and the root is the hash of
// the top page (or the single page hash for inputs <= 4096 bytes).
func buildMerkleTree(data []byte) (tree, root []byte) {
	size := int64(len(data))
	if size == 0 {
		return nil, make([]byte, fsVerityHashLen)
	}
	levels := merkleLevelSizes(size)
	n := len(levels)
	offsets := make([]int64, n+1)
	for i := 0; i < n; i++ {
		offsets[i+1] = offsets[i] + levels[n-1-i]
	}
	buf := make([]byte, offsets[n])
	// Leaf hashes.
	leafStart := offsets[n-1]
	chunks := (size + fsVerityPageSize - 1) / fsVerityPageSize
	for i := int64(0); i < chunks; i++ {
		page := make([]byte, fsVerityPageSize)
		start := i * fsVerityPageSize
		end := start + fsVerityPageSize
		if end > size {
			end = size
		}
		copy(page, data[start:end])
		sum := sha256.Sum256(page)
		copy(buf[leafStart+i*fsVerityHashLen:], sum[:])
	}
	// Upper levels: hash every page of the child level into the parent level.
	for i := n - 2; i >= 0; i-- {
		parentStart := offsets[i]
		childStart := offsets[i+1]
		childEnd := offsets[i+2]
		k := int64(0)
		for off := childStart; off < childEnd; off += fsVerityPageSize {
			sum := sha256.Sum256(buf[off : off+fsVerityPageSize])
			copy(buf[parentStart+k*fsVerityHashLen:], sum[:])
			k++
		}
	}
	if size <= fsVerityPageSize {
		return nil, append([]byte(nil), buf[:fsVerityHashLen]...)
	}
	top := sha256.Sum256(buf[0:fsVerityPageSize])
	return buf, top[:]
}

func merkleLevelSizes(size int64) []int64 {
	var levels []int64
	orig := size
	for {
		fullChunks := ceilDiv(orig, fsVerityPageSize) * fsVerityHashLen
		padded := ceilDiv(fullChunks, fsVerityPageSize) * fsVerityPageSize
		levels = append(levels, padded)
		orig = fullChunks
		if fullChunks <= fsVerityPageSize {
			break
		}
	}
	return levels
}

func ceilDiv(a, b int64) int64 { return (a + b - 1) / b }

// fsVerityDescriptor builds the 256-byte descriptor. csV2 selects the page
// info (code sign v2) layout, matching hapsigntool's FsVerityDescriptor.
func fsVerityDescriptor(fileSize int64, root []byte, treeOffset int64, csV2 bool, mapOffset, mapSize int64) []byte {
	b := make([]byte, 256)
	b[0] = 1 // fs-verity version
	b[1] = 1 // SHA-256
	b[2] = 12
	b[3] = 0 // salt size
	if !csV2 {
		// sign size is zero
		binary.LittleEndian.PutUint32(b[4:], 0)
	}
	binary.LittleEndian.PutUint64(b[8:], uint64(fileSize))
	copy(b[16:80], root)
	// salt at 80:112 stays zero
	flags := int32(0)
	if treeOffset != 0 {
		flags = 1 // FLAG_STORE_MERKLE_TREE_OFFSET
	}
	if csV2 {
		flags = (4 << 1) | flags
	}
	binary.LittleEndian.PutUint32(b[112:], uint32(flags))
	if csV2 {
		binary.LittleEndian.PutUint32(b[116:], uint32(mapSize))
		binary.LittleEndian.PutUint64(b[120:], uint64(treeOffset))
		binary.LittleEndian.PutUint64(b[128:], uint64(mapOffset))
		b[255] = 2
	} else {
		binary.LittleEndian.PutUint32(b[116:], 0)
		binary.LittleEndian.PutUint64(b[120:], uint64(treeOffset))
		binary.LittleEndian.PutUint64(b[128:], 0)
	}
	return b
}

func fsVerityDigest(descriptor []byte) []byte {
	sum := sha256.Sum256(descriptor)
	out := make([]byte, 0, 12+len(sum))
	out = append(out, []byte("FSVerity")...)
	var hdr [4]byte
	binary.LittleEndian.PutUint16(hdr[0:], 1) // SHA-256
	binary.LittleEndian.PutUint16(hdr[2:], uint16(len(sum)))
	out = append(out, hdr[:]...)
	out = append(out, sum[:]...)
	return out
}
