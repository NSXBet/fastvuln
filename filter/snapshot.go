package filter

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"time"

	"github.com/bits-and-blooms/bloom/v3"
)

// Snapshot format (little-endian unless noted):
//
//   magic[4]      = "FVLN"
//   version[1]    = SnapshotFormatVersion
//   hashFamily[1] = 1 (bits-and-blooms / murmur3)
//   reserved[2]   = 0
//   metaLen[4]    = JSON metadata length
//   meta[metaLen] = JSON-encoded snapshotMeta
//   shardCount[4]
//   for each shard:
//     nameLen[2] + name[nameLen]
//     bloomLen[4] + bloom[bloomLen]   (bloom.BloomFilter.WriteTo bytes)
//     crc32c[4] of the bloom bytes (Castagnoli)

const (
	snapshotMagic         = "FVLN"
	SnapshotFormatVersion = 1
	hashFamilyID          = 1 // bits-and-blooms murmur3
)

var (
	ErrBadMagic        = errors.New("snapshot: bad magic")
	ErrUnsupportedVer  = errors.New("snapshot: unsupported format version")
	ErrUnsupportedHash = errors.New("snapshot: unsupported hash family")
	ErrCRCMismatch     = errors.New("snapshot: shard CRC mismatch")
	ErrTruncated       = errors.New("snapshot: truncated")
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

type snapshotMeta struct {
	BuiltAt      time.Time                  `json:"built_at"`
	SourceDigest string                     `json:"source_digest"`
	ShardStats   map[string]ShardStats      `json:"shard_stats"`
	Provenance   map[string]ShardProvenance `json:"provenance,omitempty"`
}

// WriteTo writes the snapshot to w.
func (f *Filter) WriteTo(w io.Writer) (int64, error) {
	cw := &countingWriter{w: w}

	// Metadata.
	meta := snapshotMeta{
		BuiltAt:      f.stats.BuiltAt,
		SourceDigest: f.stats.SourceDigest,
		ShardStats:   f.stats.Shards,
		Provenance:   f.stats.Provenance,
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return cw.n, fmt.Errorf("snapshot: marshal meta: %w", err)
	}

	// Header.
	hdr := make([]byte, 12)
	copy(hdr[0:4], snapshotMagic)
	hdr[4] = SnapshotFormatVersion
	hdr[5] = hashFamilyID
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(metaBytes)))

	if err := cw.write(hdr); err != nil {
		return cw.n, err
	}
	if err := cw.write(metaBytes); err != nil {
		return cw.n, err
	}

	// Shard count.
	if err := cw.writeU32(uint32(len(f.names))); err != nil {
		return cw.n, err
	}

	// Each shard.
	for _, name := range f.names {
		s := f.shards[name]
		var blob bytes.Buffer
		if _, err := s.bloom.WriteTo(&blob); err != nil {
			return cw.n, fmt.Errorf("snapshot: bloom write %s: %w", name, err)
		}
		blobBytes := blob.Bytes()
		crc := crc32.Checksum(blobBytes, crcTable)

		if err := cw.writeU16(uint16(len(name))); err != nil {
			return cw.n, err
		}
		if err := cw.write([]byte(name)); err != nil {
			return cw.n, err
		}
		if err := cw.writeU32(uint32(len(blobBytes))); err != nil {
			return cw.n, err
		}
		if err := cw.write(blobBytes); err != nil {
			return cw.n, err
		}
		if err := cw.writeU32(crc); err != nil {
			return cw.n, err
		}
	}
	return cw.n, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) write(p []byte) error {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return err
}

func (c *countingWriter) writeU16(v uint16) error {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	return c.write(b[:])
}

func (c *countingWriter) writeU32(v uint32) error {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return c.write(b[:])
}

// ReadFrom reads a snapshot previously written by WriteTo.
//
// On any header / CRC / version mismatch returns a typed error. The returned
// Filter is fully built and safe for concurrent reads.
func ReadFrom(r io.Reader) (*Filter, error) {
	hdr := make([]byte, 12)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, fmt.Errorf("%w: header: %w", ErrTruncated, err)
	}
	if string(hdr[0:4]) != snapshotMagic {
		return nil, ErrBadMagic
	}
	if hdr[4] != SnapshotFormatVersion {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrUnsupportedVer, hdr[4], SnapshotFormatVersion)
	}
	if hdr[5] != hashFamilyID {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrUnsupportedHash, hdr[5], hashFamilyID)
	}
	metaLen := binary.LittleEndian.Uint32(hdr[8:12])
	metaBytes := make([]byte, metaLen)
	if _, err := io.ReadFull(r, metaBytes); err != nil {
		return nil, fmt.Errorf("%w: meta: %w", ErrTruncated, err)
	}
	var meta snapshotMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return nil, fmt.Errorf("snapshot: unmarshal meta: %w", err)
	}

	cntBuf := make([]byte, 4)
	if _, err := io.ReadFull(r, cntBuf); err != nil {
		return nil, fmt.Errorf("%w: shard count: %w", ErrTruncated, err)
	}
	count := binary.LittleEndian.Uint32(cntBuf)

	f := &Filter{
		shards: make(map[string]*shardEntry, count),
		stats: Stats{
			Shards:       meta.ShardStats,
			Provenance:   meta.Provenance,
			BuiltAt:      meta.BuiltAt,
			SourceDigest: meta.SourceDigest,
		},
	}
	names := make([]string, 0, count)

	var totalBytes uint64
	for i := uint32(0); i < count; i++ {
		nameLenBuf := make([]byte, 2)
		if _, err := io.ReadFull(r, nameLenBuf); err != nil {
			return nil, fmt.Errorf("%w: shard name len: %w", ErrTruncated, err)
		}
		nameLen := binary.LittleEndian.Uint16(nameLenBuf)
		nameBuf := make([]byte, nameLen)
		if _, err := io.ReadFull(r, nameBuf); err != nil {
			return nil, fmt.Errorf("%w: shard name: %w", ErrTruncated, err)
		}
		name := string(nameBuf)
		blobLenBuf := make([]byte, 4)
		if _, err := io.ReadFull(r, blobLenBuf); err != nil {
			return nil, fmt.Errorf("%w: blob len for %s: %w", ErrTruncated, name, err)
		}
		blobLen := binary.LittleEndian.Uint32(blobLenBuf)
		blob := make([]byte, blobLen)
		if _, err := io.ReadFull(r, blob); err != nil {
			return nil, fmt.Errorf("%w: blob for %s: %w", ErrTruncated, name, err)
		}
		crcBuf := make([]byte, 4)
		if _, err := io.ReadFull(r, crcBuf); err != nil {
			return nil, fmt.Errorf("%w: crc for %s: %w", ErrTruncated, name, err)
		}
		want := binary.LittleEndian.Uint32(crcBuf)
		got := crc32.Checksum(blob, crcTable)
		if got != want {
			return nil, fmt.Errorf("%w: shard %s: got %x want %x", ErrCRCMismatch, name, got, want)
		}
		bf := &bloom.BloomFilter{}
		if _, err := bf.ReadFrom(bytes.NewReader(blob)); err != nil {
			return nil, fmt.Errorf("snapshot: bloom read %s: %w", name, err)
		}
		st := meta.ShardStats[name]
		f.shards[name] = &shardEntry{bloom: bf, stats: st}
		names = append(names, name)
		totalBytes += st.Bytes
	}
	// Re-sort defensively even though writer emits sorted.
	f.names = names
	f.stats.TotalBytes = totalBytes
	return f, nil
}
