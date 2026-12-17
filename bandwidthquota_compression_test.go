package argus

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"compress/gzip"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

func TestParseCompression(t *testing.T) {
	valid := map[string]compressionSpec{
		"none":    {method: compressionNone},
		"gzip":    {method: compressionGzip, level: 6},
		"gzip:1":  {method: compressionGzip, level: 1},
		"zstd":    {method: compressionZstd, level: 3},
		"zstd:19": {method: compressionZstd, level: 19},
		"xz":      {method: compressionXz, level: 6},
		"xz:0":    {method: compressionXz, level: 0},
		"xz:9":    {method: compressionXz, level: 9},
		"lzma2":   {method: compressionLzma2, level: 6},
		"lzma2:0": {method: compressionLzma2, level: 0},
		"lzma2:9": {method: compressionLzma2, level: 9},
	}
	for input, want := range valid {
		got, err := parseCompression(input)
		if err != nil {
			t.Errorf("parseCompression(%q) error: %v", input, err)
			continue
		}
		if got != want {
			t.Errorf("parseCompression(%q) = %#v, want %#v", input, got, want)
		}
	}

	for _, input := range []string{"", "brotli", "gzip:0", "gzip:10", "zstd:23", "xz:10", "none:1", "zstd:x"} {
		if _, err := parseCompression(input); err == nil {
			t.Errorf("parseCompression(%q) unexpectedly succeeded", input)
		}
	}
}

func TestCompressionStringRoundTrips(t *testing.T) {
	for _, input := range []string{"none", "gzip:9", "zstd:3", "xz:6"} {
		spec, err := parseCompression(input)
		if err != nil {
			t.Fatal(err)
		}
		if spec.String() != input {
			t.Errorf("%q round-tripped to %q", input, spec.String())
		}
	}
}

func TestCompressionWritersProduceReadableStreams(t *testing.T) {
	payload := []byte(strings.Repeat("mirror bandwidth quota snapshot payload ", 512))
	for _, method := range []string{"none", "gzip:6", "zstd:3", "xz:6"} {
		spec, err := parseCompression(method)
		if err != nil {
			t.Fatal(err)
		}
		var buffer bytes.Buffer
		writer, err := spec.newWriter(&buffer)
		if err != nil {
			t.Fatalf("%s newWriter: %v", method, err)
		}
		if _, err := writer.Write(payload); err != nil {
			t.Fatalf("%s write: %v", method, err)
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("%s close: %v", method, err)
		}

		var reader io.Reader = &buffer
		switch spec.methodName() {
		case compressionGzip:
			reader, err = gzip.NewReader(&buffer)
		case compressionZstd:
			decoder, zerr := zstd.NewReader(&buffer)
			if zerr == nil {
				defer decoder.Close()
				reader = decoder
			}
			err = zerr
		case compressionXz:
			reader, err = xz.NewReader(&buffer)
		}
		if err != nil {
			t.Fatalf("%s reader: %v", method, err)
		}
		decoded, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("%s read: %v", method, err)
		}
		if !bytes.Equal(decoded, payload) {
			t.Fatalf("%s round-trip mismatch (%d vs %d bytes)", method, len(decoded), len(payload))
		}
	}
}
