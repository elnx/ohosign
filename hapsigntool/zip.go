package hapsigntool

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"sort"
	"strings"
)

const (
	zipLocalHeaderSize = 30
	pageSize4K         = 4096
	bitmapName         = ".pages.info"
)

type zipEntry struct {
	name       string
	method     uint16
	flags      uint16
	crc        uint32
	compSize   uint64
	uncompSize uint64
	extra      []byte
	comment    string
	raw        []byte // compressed bytes
	source     *zip.File
	dataOffset uint64
	isBitmap   bool
}

func loadZip(path string) ([]*zipEntry, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	entries, err := loadZipBytes(data)
	return entries, data, err
}

func loadZipBytes(data []byte) ([]*zipEntry, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	var entries []*zipEntry
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		off, err := f.DataOffset()
		if err != nil {
			return nil, err
		}
		raw := data[off : off+int64(f.CompressedSize64)]
		e := &zipEntry{
			name:       f.Name,
			method:     f.Method,
			flags:      f.Flags &^ 0x08,
			crc:        f.CRC32,
			compSize:   f.CompressedSize64,
			uncompSize: f.UncompressedSize64,
			extra:      append([]byte(nil), f.Extra...),
			comment:    f.Comment,
			raw:        raw,
			source:     f,
			isBitmap:   f.Name == bitmapName,
		}
		if e.method == 0 {
			e.uncompSize = uint64(len(raw))
			e.compSize = uint64(len(raw))
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func isRunnableFile(name string) bool {
	return strings.HasSuffix(name, ".an") || strings.HasSuffix(name, ".abc") || strings.HasPrefix(name, "libs/")
}

func isNativeFile(name string) bool {
	return strings.HasSuffix(name, ".an") || strings.HasPrefix(name, "libs/")
}

func sortZipEntries(entries []*zipEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.method == 0 && b.method == 0 {
			pa, pb := entryPriority(a), entryPriority(b)
			if pa != pb {
				return pa < pb
			}
			return a.name < b.name
		}
		if a.method == 0 {
			return true
		}
		if b.method == 0 {
			return false
		}
		return a.name < b.name
	})
}

func entryPriority(e *zipEntry) int {
	if e.isBitmap {
		return 1
	}
	if isRunnableFile(e.name) {
		return 0
	}
	return 2
}

// layoutZip assigns data offsets and alignment padding. It mirrors
// hapsigntool's Zip::alignment: stored runnable entries and the bitmap are
// 4K aligned, the first non-runnable entry is 4K aligned, and remaining
// stored entries use 4-byte alignment. Compressed entries are left untouched.
func layoutZip(entries []*zipEntry, baseOffset uint64) int64 {
	offset := baseOffset
	firstNonRunnable := true
	for _, e := range entries {
		align := 4
		if e.method != 0 && !firstNonRunnable {
			// Compressed entries after the data section are not aligned.
			e.extra = append([]byte(nil), e.extra...)
		} else {
			if e.isBitmap || (e.method == 0 && isRunnableFile(e.name)) {
				align = pageSize4K
			} else if firstNonRunnable {
				align = pageSize4K
				firstNonRunnable = false
			} else if strings.HasPrefix(e.name, "resources/resfile/") && e.uncompSize >= 1024*1024 {
				align = pageSize4K
			}
			extra := append([]byte(nil), e.extra...)
			headerLen := zipLocalHeaderSize + len(e.name) + len(extra)
			pad := 0
			if rem := (int(offset) + headerLen) % align; rem != 0 {
				pad = align - rem
			}
			if pad > 0 {
				extra = append(extra, make([]byte, pad)...)
			}
			e.extra = extra
		}
		e.dataOffset = offset + zipLocalHeaderSize + uint64(len(e.name)+len(e.extra))
		offset = e.dataOffset + e.compSize
	}
	return int64(offset)
}

func firstNonRunnableOffset(entries []*zipEntry) int64 {
	for _, e := range entries {
		if e.isBitmap {
			continue
		}
		if !(e.method == 0 && isRunnableFile(e.name)) {
			return int64(e.dataOffset)
		}
	}
	return 0
}

func generatePageInfo(entries []*zipEntry, maxOffset int64) ([]byte, error) {
	if maxOffset <= 0 {
		return nil, nil
	}
	if maxOffset%pageSize4K != 0 {
		return nil, fmt.Errorf("data section offset %d is not 4K aligned", maxOffset)
	}
	pages := maxOffset / pageSize4K
	bits := pages * 4
	byteLen := ((bits + 63) / 64) * 8
	bitmap := make([]byte, byteLen)
	set := func(bit int) {
		if bit >= 0 && bit/8 < len(bitmap) {
			bitmap[bit/8] |= 1 << uint(bit%8)
		}
	}
	mark := func(start, end int64, elf bool) {
		if end <= start {
			return
		}
		first := start / pageSize4K
		last := end / pageSize4K
		if end%pageSize4K != 0 {
			last++
		}
		for p := first; p < last; p++ {
			if elf {
				set(int(p) * 4)
			} else {
				set(int(p)*4 + 1)
			}
		}
	}
	for _, e := range entries {
		if e.method != 0 || !isRunnableFile(e.name) {
			continue
		}
		start := int64(e.dataOffset)
		end := start + int64(e.uncompSize)
		if strings.HasSuffix(e.name, ".abc") {
			mark(start, end, false)
			continue
		}
		data, err := readEntryData(e)
		if err != nil {
			return nil, err
		}
		segs, err := elfExecSegments(data)
		if err != nil || len(segs) == 0 {
			continue
		}
		for _, seg := range segs {
			mark(start+int64(seg.off), start+int64(seg.off+seg.filesz), true)
		}
	}
	return bitmap, nil
}

type execSegment struct {
	off    uint64
	filesz uint64
}

func readEntryData(e *zipEntry) ([]byte, error) {
	if e.method == 0 {
		return e.raw, nil
	}
	if e.source == nil {
		return nil, fmt.Errorf("%s: no source for decompression", e.name)
	}
	rc, err := e.source.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func writeZip(entries []*zipEntry) (data, cd, eocd []byte, cdOffset int64, err error) {
	var buf bytes.Buffer
	cw := &countWriter{w: &buf}
	zw := zip.NewWriter(cw)
	for _, e := range entries {
		fh := &zip.FileHeader{
			Name:               e.name,
			Method:             e.method,
			Flags:              e.flags,
			CRC32:              e.crc,
			CompressedSize64:   e.compSize,
			UncompressedSize64: e.uncompSize,
			Extra:              e.extra,
			Comment:            e.comment,
		}
		fh.ReaderVersion = 20
		fh.CreatorVersion = 20
		w, err := zw.CreateRaw(fh)
		if err != nil {
			return nil, nil, nil, 0, err
		}
		if err := zw.Flush(); err != nil {
			return nil, nil, nil, 0, err
		}
		e.dataOffset = uint64(cw.n)
		if _, err := w.Write(e.raw); err != nil {
			return nil, nil, nil, 0, err
		}
		if err := zw.Flush(); err != nil {
			return nil, nil, nil, 0, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, nil, nil, 0, err
	}
	out := buf.Bytes()
	eocdStart, err := findEOCD(out)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	cdOffset = int64(binary.LittleEndian.Uint32(out[eocdStart+16:]))
	if cdOffset == 0xFFFFFFFF || binary.LittleEndian.Uint16(out[eocdStart+10:]) == 0xFFFF {
		return nil, nil, nil, 0, fmt.Errorf("zip64 output is not supported")
	}
	return out[:cdOffset], out[cdOffset:eocdStart], out[eocdStart:], cdOffset, nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func findEOCD(data []byte) (int, error) {
	min := len(data) - 22 - 65535
	if min < 0 {
		min = 0
	}
	for i := len(data) - 22; i >= min; i-- {
		if binary.LittleEndian.Uint32(data[i:]) != 0x06054b50 {
			continue
		}
		commentLen := int(binary.LittleEndian.Uint16(data[i+20:]))
		if i+22+commentLen == len(data) {
			return i, nil
		}
	}
	return 0, fmt.Errorf("zip: end of central directory not found")
}

func crc32Sum(b []byte) uint32 { return crc32.ChecksumIEEE(b) }
