package network

import (
	"net/netip"
	d "piperroot/internal/detection"
	"strconv"
)

func Inspect(m map[string]string, limit int64) []d.Rule {
	var out []d.Rule
	add := func(id, level, why string) {
		out = append(out, d.Signal(id, "Network", level, "Medium", why, "Approved service, backup, NAT or reverse proxy", "Check direction, bytes, destination and process against independent flow data"))
	}
	if m["socket_state"] == "0A" {
		add("NET.listen", "INFORMATIONAL", "Listening socket observed")
	}
	dst := m["destination"]
	if a, e := netip.ParseAddrPort(dst); e == nil {
		dst = a.Addr().Unmap().String()
	}
	if ip, e := netip.ParseAddr(dst); e == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && m["socket_state"] == "01" {
		add("NET.external", "LOW", "Established socket with external peer. Initiator unknown")
	}
	if n, _ := strconv.ParseInt(m["bytes_out"], 10, 64); n >= limit {
		add("NET.volume", "HIGH", "Large reported outbound byte count. Authorization unknown")
	}
	return out
}
