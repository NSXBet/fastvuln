package stream

import (
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

// EncodingZstd is the Blob.Encoding this build writes and reads: the file as
// one Zstandard frame (ADR-0016).
const EncodingZstd = "zstd"

// maxWindow is the largest Zstandard window a consumer accepts. The window is
// memory the decoder allocates on the word of the blob, before a byte of the
// file is checked; 32 MiB covers every level of the reference encoder up to
// 20. Publish decodes each blob with this limit before uploading it.
const maxWindow = 32 << 20

// compress returns data as one Zstandard frame. The same input gives the
// same frame, so a file compressed twice is still one blob.
func compress(data []byte) ([]byte, error) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedBestCompression), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, fmt.Errorf("stream: zstd: %w", err)
	}
	defer enc.Close()
	return enc.EncodeAll(data, make([]byte, 0, len(data)/2)), nil
}

// decompress reads the file a blob holds. It decodes on the caller's
// goroutine and holds one window; the caller bounds how much it reads.
func decompress(r io.Reader) (io.ReadCloser, error) {
	dec, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxWindow))
	if err != nil {
		return nil, fmt.Errorf("stream: zstd: %w", err)
	}
	return dec.IOReadCloser(), nil
}
