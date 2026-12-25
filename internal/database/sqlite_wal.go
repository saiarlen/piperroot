package database

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// SQLiteWAL walks the current generation only. Emit one observation per
// verified commit marker, without applying any pages to a database.
func SQLiteWAL(r io.Reader, maxBytes int64, maxFrames int, commit func(first, last int, pages uint32) bool) error {
	var h [32]byte
	be := binary.BigEndian
	if maxBytes < 32 {
		return errors.New("SQLite WAL byte limit")
	}
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return errors.New("truncated SQLite WAL header")
	}
	var order binary.ByteOrder
	switch be.Uint32(h[:]) {
	case 0x377f0682:
		order = binary.LittleEndian
	case 0x377f0683:
		order = be
	default:
		return errors.New("invalid SQLite WAL magic")
	}
	size := be.Uint32(h[8:])
	if be.Uint32(h[4:]) != 3007000 || size < 512 || size > 65536 || size&(size-1) != 0 {
		return errors.New("unsupported SQLite WAL header")
	}
	var a, b uint32
	sum := func(data []byte) {
		for len(data) > 0 {
			a += order.Uint32(data) + b
			b += order.Uint32(data[4:]) + a
			data = data[8:]
		}
	}
	sum(h[:24])
	if a != be.Uint32(h[24:]) || b != be.Uint32(h[28:]) {
		return errors.New("invalid SQLite WAL header checksum")
	}
	frame := make([]byte, 24+size)
	first := 1
	for n := 1; ; n++ {
		if n > maxFrames || int64(n)*int64(len(frame))+32 > maxBytes {
			var extra [1]byte
			if _, err := io.ReadFull(r, extra[:]); err != io.EOF {
				return errors.New("SQLite WAL frame or byte limit")
			}
			if n != first {
				return errors.New("SQLite WAL tail without commit marker")
			}
			return nil
		}
		_, err := io.ReadFull(r, frame)
		if err == io.EOF {
			if n != first {
				return errors.New("SQLite WAL tail without commit marker")
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("incomplete SQLite WAL frame %d", n)
		}
		if be.Uint32(frame) == 0 || !bytes.Equal(frame[8:16], h[16:24]) {
			return fmt.Errorf("stale or invalid SQLite WAL frame %d", n)
		}
		sum(frame[:8])
		sum(frame[24:])
		if a != be.Uint32(frame[16:]) || b != be.Uint32(frame[20:]) {
			return fmt.Errorf("SQLite WAL checksum mismatch at frame %d", n)
		}
		if pages := be.Uint32(frame[4:]); pages != 0 {
			if !commit(first, n, pages) {
				return errors.New("SQLite WAL analysis interrupted")
			}
			first = n + 1
		}
	}
}
