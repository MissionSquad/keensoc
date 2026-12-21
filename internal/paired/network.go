package paired

import (
	"math"
	"net/netip"
	"strconv"
	"strings"
)

// This map only selects a validator. CEL must explicitly choose the direction
// of peer/local and client/server addresses before any flow reaches a batch.
var networkAttributes = map[string]string{
	"source.address": "ip", "destination.address": "ip", "server.address": "ip",
	"network.peer.address": "ip", "network.local.address": "ip",
	"client.port": "port", "server.port": "port", "source.port": "port",
	"destination.port": "port", "network.peer.port": "port", "network.local.port": "port",
	"network.transport": "protocol", "network.protocol.name": "protocol",
	"network.bytes": "count", "network.packets": "count", "network.tcp.flags": "flags",
	"source.geo.country.iso_code": "country", "source.as.number": "asn", "source.reputation": "reputation",
}

var networkOutputs = map[string]string{
	"destination_ip": "ip", "source_port": "port", "destination_port": "port",
	"protocol": "protocol", "bytes": "count", "packets": "count", "tcp_flags": "flags",
	"source_country": "country", "source_asn": "asn", "source_reputation": "reputation",
}

// CEL, OTLP and JSON replay represent integral values differently. Keep the
// result exact across both projections and the JavaScript receiver.
func unsignedField(v any, max int64) (int64, bool) {
	var n int64
	switch x := v.(type) {
	case int:
		n = int64(x)
	case int32:
		n = int64(x)
	case int64:
		n = x
	case uint64:
		if x > uint64(max) {
			return 0, false
		}
		n = int64(x)
	case float64:
		if x < 0 || x > float64(max) || math.Trunc(x) != x {
			return 0, false
		}
		n = int64(x)
	case string:
		number, err := strconv.ParseUint(x, 10, 53)
		if err != nil {
			return 0, false
		}
		n = int64(number)
	default:
		return 0, false
	}
	return n, n >= 0 && n <= max
}

func networkField(field string, v any) (any, bool) {
	if !scalar(v) {
		return nil, false
	}
	text, _ := v.(string)
	switch field {
	case "ip":
		address, err := netip.ParseAddr(text)
		if err == nil && address.Zone() == "" {
			return address.String(), true
		}
	case "port":
		return unsignedField(v, 65535)
	case "count":
		return unsignedField(v, 1<<53-1)
	case "asn":
		n, ok := unsignedField(v, 1<<32-1)
		return n, ok && n > 0
	case "country":
		country := strings.ToUpper(text)
		if len(country) == 2 && country[0] >= 'A' && country[0] <= 'Z' && country[1] >= 'A' && country[1] <= 'Z' {
			return country, true
		}
	case "reputation":
		switch rep := strings.ToLower(text); rep {
		case "malicious", "suspicious", "benign", "unknown":
			return rep, true
		}
	case "protocol":
		switch protocol := strings.ToLower(text); protocol {
		case "tcp", "udp", "icmp", "icmpv6", "sctp", "quic", "ip", "ipv4", "ipv6", "unix", "udp-lite", "gre", "esp", "ah", "dccp", "http", "https", "tls", "dns", "ssh", "ftp", "smtp", "imap", "pop3", "ntp", "smb", "rdp", "arp":
			return protocol, true
		}
	case "flags":
		if mask, ok := unsignedField(v, 511); ok {
			return mask, true
		}
		flags := strings.FieldsFunc(strings.ToUpper(text), func(r rune) bool { return r == ',' || r == ' ' || r == '|' })
		if len(flags) == 0 || len(flags) > 9 {
			return nil, false
		}
		for _, flag := range flags {
			switch flag {
			case "FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "NS":
			default:
				return nil, false
			}
		}
		return strings.Join(flags, ","), true
	}
	return nil, false
}
