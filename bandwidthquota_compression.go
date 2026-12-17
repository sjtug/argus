package argus

import (
	"compress/gzip"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// Backup compression methods for the rotation `compression <method>:<level>`
// directive.
const (
	compressionNone  = "none"
	compressionGzip  = "gzip"
	compressionZstd  = "zstd"
	compressionXz    = "xz"
	compressionLzma2 = "lzma2"
)

// compressionSpec is a parsed `<method>:<level>` backup compression selector.
// The zero value is the uncompressed method, so it stays comparable for
// rotationPolicy equality checks and prints back to its canonical text form.
type compressionSpec struct {
	method string
	level  int
}

type compressionMethod struct {
	extension string
	minLevel  int
	maxLevel  int
	defLevel  int
}

// compressionMethods lists every supported method with its level range. Levels
// follow each tool's conventional scale: gzip 1-9, zstd 1-22, xz 0-9.
var compressionMethods = map[string]compressionMethod{
	compressionNone:  {extension: ""},
	compressionGzip:  {extension: ".gz", minLevel: 1, maxLevel: 9, defLevel: 6},
	compressionZstd:  {extension: ".zst", minLevel: 1, maxLevel: 22, defLevel: 3},
	compressionXz:    {extension: ".xz", minLevel: 0, maxLevel: 9, defLevel: 6},
	compressionLzma2: {extension: ".lzma2", minLevel: 0, maxLevel: 9, defLevel: 6},
}

// parseCompression reads a `<method>` or `<method>:<level>` selector. An empty
// string selects the default method chosen by the caller.
func parseCompression(raw string) (compressionSpec, error) {
	method, levelText, hasLevel := strings.Cut(raw, ":")
	definition, known := compressionMethods[method]
	if !known {
		return compressionSpec{}, fmt.Errorf("unknown compression method %q", method)
	}
	spec := compressionSpec{method: method, level: definition.defLevel}
	if !hasLevel {
		return spec, nil
	}
	if method == compressionNone {
		return compressionSpec{}, fmt.Errorf("compression method %q does not take a level", method)
	}
	level, err := strconv.Atoi(levelText)
	if err != nil {
		return compressionSpec{}, fmt.Errorf("invalid compression level %q: %w", levelText, err)
	}
	if level < definition.minLevel || level > definition.maxLevel {
		return compressionSpec{}, fmt.Errorf("compression level for %s must be between %d and %d, got %d", method, definition.minLevel, definition.maxLevel, level)
	}
	spec.level = level
	return spec, nil
}

func (c compressionSpec) methodName() string {
	if c.method == "" {
		return compressionNone
	}
	return c.method
}

func (c compressionSpec) extension() string {
	return compressionMethods[c.methodName()].extension
}

func (c compressionSpec) String() string {
	if c.methodName() == compressionNone {
		return compressionNone
	}
	return fmt.Sprintf("%s:%d", c.method, c.level)
}

// newWriter wraps w with the configured compressor. The returned closer must be
// closed to flush the stream; it never closes w itself.
func (c compressionSpec) newWriter(w io.Writer) (io.WriteCloser, error) {
	switch c.methodName() {
	case compressionNone:
		return nopWriteCloser{w}, nil
	case compressionGzip:
		return gzip.NewWriterLevel(w, c.level)
	case compressionZstd:
		return zstd.NewWriter(w,
			zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(c.level)),
			zstd.WithEncoderConcurrency(1))
	case compressionXz:
		return xz.WriterConfig{DictCap: xzDictCap(c.level)}.NewWriter(w)
	case compressionLzma2:
		return lzma.Writer2Config{DictCap: xzDictCap(c.level)}.NewWriter2(w)
	default:
		return nil, fmt.Errorf("unsupported compression method %q", c.method)
	}
}

// xzDictCap maps an xz/lzma2 level (0-9) to the dictionary size the xz CLI
// uses for that preset, which is what controls compression strength.
func xzDictCap(level int) int {
	switch level {
	case 0:
		return 256 * 1024
	case 1:
		return 1 << 20
	case 2:
		return 2 << 20
	case 3:
		return 4 << 20
	case 4, 5, 6:
		return 8 << 20
	case 7:
		return 16 << 20
	case 8:
		return 32 << 20
	default: // 9
		return 64 << 20
	}
}

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error { return nil }
