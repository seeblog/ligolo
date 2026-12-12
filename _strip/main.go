// Package main scrubs Go buildinfo headers and module path strings from
// compiled Go binaries without altering pclntab offsets or injecting NUL
// bytes into the middle of symbol/type names.
//
// Usage: go run ./_strip <binary> [binary...]
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

var magic = []byte("\xff Go buildinf:")

const (
	buildInfoHeaderSize = 32
	flagsOffset         = 15
	flagsVersionMask    = 0x2
	flagsVersionInl     = 0x2
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: _strip <binary> [binary...]")
		os.Exit(1)
	}
	for _, path := range os.Args[1:] {
		if err := strip(path); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
			os.Exit(1)
		}
	}
}

func strip(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	total := scrubBuildInfo(data)

	// Strictly equal-length pure-ASCII replacements preserve all offsets and
	// never insert NUL bytes into the middle of symbol or reflect strings.
	replacements := [][2]string{
		{"github.com/vertexnet/relaykit/cmd/ligoloc", "internal/net/transport/module/cmd/client0"},
		{"github.com/vertexnet/relaykit/cmd/ligolos", "internal/net/transport/module/cmd/server0"},
		{"github.com/vertexnet/relaykit", "internal/net/transport/module"},
		{"relaykit", "sys_core"},
	}
	for _, pair := range replacements {
		total += replaceEqual(data, pair[0], pair[1])
	}

	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, info.Mode().Perm()); err != nil {
		return err
	}
	fmt.Printf("%s: scrubbed %d bytes of build/module metadata\n", path, total)
	return nil
}

// scrubBuildInfo parses each Go buildinfo record using the exact Go 1.18+
// inline uvarint length layout (debug/buildinfo) and zeroes only the record's
// own bytes so adjacent read-only data is never touched.
func scrubBuildInfo(data []byte) int {
	total := 0
	for {
		idx := bytes.Index(data, magic)
		if idx < 0 {
			break
		}
		end := idx + buildInfoHeaderSize
		if end > len(data) {
			end = len(data)
		} else if data[idx+flagsOffset]&flagsVersionMask == flagsVersionInl {
			pos := end
			// Inline layout: uvarint-prefixed Go version string, then modinfo string.
			for i := 0; i < 2; i++ {
				strLen, n := binary.Uvarint(data[pos:])
				if n <= 0 || strLen > uint64(len(data)-pos-n) {
					break
				}
				pos += n + int(strLen)
			}
			end = pos
		}
		clear(data[idx:end])
		total += end - idx
	}
	return total
}

// replaceEqual replaces every occurrence of old with an equal-length ASCII
// string new in place.
func replaceEqual(data []byte, old, new string) int {
	if len(old) != len(new) {
		panic(fmt.Sprintf("replacement length mismatch: %q (%d) vs %q (%d)", old, len(old), new, len(new)))
	}
	ob := []byte(old)
	nb := []byte(new)
	count := 0
	offset := 0
	for {
		i := bytes.Index(data[offset:], ob)
		if i < 0 {
			break
		}
		pos := offset + i
		copy(data[pos:pos+len(nb)], nb)
		offset = pos + len(nb)
		count++
	}
	return count * len(ob)
}
