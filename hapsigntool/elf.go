package hapsigntool

import (
	"bytes"
	"debug/elf"
)

func elfExecSegments(data []byte) ([]execSegment, error) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var segs []execSegment
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && p.Filesz > 0 {
			segs = append(segs, execSegment{off: p.Off, filesz: p.Filesz})
		}
	}
	return segs, nil
}
