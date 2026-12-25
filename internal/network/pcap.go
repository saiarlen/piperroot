package network

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"time"
)

// Capture streams classic PCAP 2.4. Only bounded link, IP and transport
// headers are interpreted. Payload bytes are skipped, never indexed.
func Capture(ctx context.Context, r io.Reader, max int, emit func(int, time.Time, map[string]string, string) bool) error {
	var head [24]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return fmt.Errorf("PCAP header: %w", err)
	}
	var order binary.ByteOrder = binary.LittleEndian
	switch binary.LittleEndian.Uint32(head[:4]) {
	case 0xa1b2c3d4, 0xa1b23c4d:
	case 0xd4c3b2a1, 0x4d3cb2a1:
		order = binary.BigEndian
	default:
		return errors.New("unsupported PCAP signature")
	}
	scale := int64(1000)
	if order.Uint32(head[:]) == 0xa1b23c4d {
		scale = 1
	}
	snap := order.Uint32(head[16:])
	if order.Uint16(head[4:]) != 2 || order.Uint16(head[6:]) != 4 || order.Uint32(head[20:]) != 1 || snap == 0 {
		return errors.New("expected Ethernet PCAP 2.4")
	}
	var buf [160]byte
	for n := 1; ctx.Err() == nil; n++ {
		if _, err := io.ReadFull(r, head[:16]); err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("PCAP packet %d header: %w", n, err)
		}
		if n > max {
			return errors.New("PCAP packet limit")
		}
		sec, frac := order.Uint32(head[:]), int64(order.Uint32(head[4:]))*scale
		captured, wire := order.Uint32(head[8:]), order.Uint32(head[12:])
		if captured == 0 || captured > snap || captured > wire || captured > 1<<20 || frac >= 1e9 {
			return fmt.Errorf("invalid PCAP header at packet %d", n)
		}
		prefix := min(int(captured), len(buf))
		if _, err := io.ReadFull(r, buf[:prefix]); err != nil {
			return fmt.Errorf("PCAP packet %d body: %w", n, err)
		}
		if _, err := io.CopyN(io.Discard, r, int64(captured)-int64(prefix)); err != nil {
			return fmt.Errorf("PCAP packet %d payload: %w", n, err)
		}
		fields, issue := packet(buf[:prefix], wire)
		if fields != nil {
			fields["captured_bytes"] = fmt.Sprint(captured)
			fields["wire_bytes"] = fmt.Sprint(wire)
		}
		if !emit(n, time.Unix(int64(sec), frac).UTC(), fields, issue) {
			return ctx.Err()
		}
	}
	return ctx.Err()
}

func packet(b []byte, wire uint32) (map[string]string, string) {
	const short = "truncated or invalid packet headers"
	u := binary.BigEndian.Uint16
	if len(b) < 14 {
		return nil, short
	}
	typ := u(b[12:])
	off := 14
	for (typ == 0x8100 || typ == 0x88a8) && off < 22 {
		if len(b) < off+4 {
			return nil, short
		}
		typ = u(b[off+2:])
		off += 4
	}
	b = b[off:]
	var src, dst netip.Addr
	var next byte
	var size, header int
	switch typ {
	case 0x800:
		if len(b) < 20 || b[0]>>4 != 4 {
			return nil, short
		}
		header = int(b[0]&15) * 4
		size = int(u(b[2:]))
		if header < 20 || header > len(b) {
			return nil, short
		}
		if u(b[6:])&0x3fff != 0 {
			return nil, "fragmented IPv4 packet"
		}
		src, _ = netip.AddrFromSlice(b[12:16])
		dst, _ = netip.AddrFromSlice(b[16:20])
		next = b[9]
	case 0x86dd:
		if len(b) < 40 || b[0]>>4 != 6 {
			return nil, short
		}
		header = 40
		size = header + int(u(b[4:]))
		src, _ = netip.AddrFromSlice(b[8:24])
		dst, _ = netip.AddrFromSlice(b[24:40])
		next = b[6]
	default:
		return nil, "unsupported Ethernet type"
	}
	if size < header || size+off > int(wire) {
		return nil, short
	}
	b = b[header:min(size, len(b))]
	fields := map[string]string{"ip": src.String(), "ip_bytes": strconv.Itoa(size)}
	switch next {
	case 6:
		if len(b) < 20 || int(b[12]>>4)*4 < 20 || int(b[12]>>4)*4 > len(b) {
			return nil, short
		}
		fields["protocol"] = "tcp"
		fields["tcp_flags"] = fmt.Sprintf("0x%02x", b[13])
	case 17:
		if len(b) < 8 || int(u(b[4:])) < 8 || int(u(b[4:])) > size-header {
			return nil, short
		}
		fields["protocol"] = "udp"
	default:
		return nil, "unsupported transport or IPv6 extension header"
	}
	fields["source_port"] = strconv.Itoa(int(u(b)))
	fields["destination"] = netip.AddrPortFrom(dst, u(b[2:])).String()
	return fields, ""
}
