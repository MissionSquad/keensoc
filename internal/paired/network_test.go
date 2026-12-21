package paired

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/MissionSquad/keensoc/internal/filter"
	"github.com/MissionSquad/keensoc/internal/otlp"
)

func TestNetworkProjectionRequiresApprovedExtraction(t *testing.T) {
	raw := otlp.Event{SignalType: "log", ServiceName: "router", Body: "private", Attributes: map[string]any{
		"source.address": "10.0.0.4", "destination.address": "2001:db8::f", "source.port": int64(53100),
		"destination.port": "443", "network.transport": "TCP", "network.bytes": float64(1024), "network.packets": int64(3),
		"network.tcp.flags": "syn | ACK", "source.as.number": uint64(64512), "source.reputation": "Suspicious",
		"http.request.header.authorization": "private", "network.payload": "private",
	}, ResourceAttrs: map[string]any{"source.geo.country.iso_code": "de", "secret": "private"}}
	clean := Sanitize(raw)
	encoded, err := json.Marshal(clean)
	if err != nil || strings.Contains(string(encoded), "private") {
		t.Fatalf("sample projection: %s, %v", encoded, err)
	}
	if !reflect.DeepEqual(clean, Sanitize(clean)) {
		t.Fatal("sample changed on second projection")
	}
	engine, err := filter.New()
	if err != nil {
		t.Fatal(err)
	}
	const rule = `version: "1.0"
service_name: router
filtering:
  include_conditions: ['signal_type == "log"']
extraction:
  fields:
    source_ip: 'attributes["source.address"]'
    destination_ip: 'attributes["destination.address"]'
    source_port: 'attributes["source.port"]'
    destination_port: 'attributes["destination.port"]'
    protocol: 'attributes["network.transport"]'
    bytes: 'attributes["network.bytes"]'
    packets: 'attributes["network.packets"]'
    tcp_flags: 'attributes["network.tcp.flags"]'
    source_asn: 'attributes["source.as.number"]'
    source_country: 'resource_attrs["source.geo.country.iso_code"]'
    source_reputation: 'attributes["source.reputation"]'
`
	for _, test := range []struct {
		config string
		want   map[string]any
	}{
		{strings.Split(rule, "    destination_ip:")[0], map[string]any{"source_ip": "10.0.0.4"}},
		{rule, map[string]any{"source_ip": "10.0.0.4", "destination_ip": "2001:db8::f", "source_port": int64(53100),
			"destination_port": int64(443), "protocol": "tcp", "bytes": int64(1024), "packets": int64(3), "tcp_flags": "SYN,ACK",
			"source_asn": int64(64512), "source_country": "DE", "source_reputation": "suspicious"}},
	} {
		candidate, err := engine.CompileAndValidate(test.config)
		if err != nil {
			t.Fatal(err)
		}
		fields, err := candidate.Evaluate(clean)
		if err != nil {
			t.Fatal(err)
		}
		if got := Project(Project(fields)); !reflect.DeepEqual(got, test.want) {
			t.Fatalf("got %#v want %#v", got, test.want)
		}
	}
}

func TestNetworkFieldsRejectSensitiveAndOutOfRangeValues(t *testing.T) {
	invalid := map[string][]any{
		"ip":   {"private", "host.example:443", "fe80::1%en0", "1.2.3.456"},
		"port": {-1, 65536, 443.5, "443/tcp"}, "count": {-1, 1.5, math.Inf(1), math.NaN(), uint64(1 << 53), "9007199254740992"},
		"protocol": {"tcp secret", "password"}, "flags": {"SYN,secret", 512, "512", ""},
		"country": {"U1", "USA", "password"}, "asn": {0, uint64(1 << 32), "private"}, "reputation": {"private", "benign injected"},
	}
	for _, field := range []struct {
		names   map[string]string
		project func(map[string]any) map[string]any
	}{{networkAttributes, attributes}, {networkOutputs, Project}} {
		for name, typ := range field.names {
			for _, value := range append(invalid[typ], true, nil, []string{"secret"}) {
				if _, ok := field.project(map[string]any{name: value})[name]; ok {
					t.Errorf("%s leaked %v", name, value)
				}
			}
		}
	}
	for _, ip := range []string{"8.8.8.8", "172.16.0.1", "fd00::2", "2001:4860:4860::8888"} {
		if g := Project(map[string]any{"destination_ip": ip}); g["destination_ip"] != ip {
			t.Errorf("missing address %s", ip)
		}
	}
}

func TestNetworkExampleOmitsUnavailableValues(t *testing.T) {
	const rule = `version: "1.0"
service_name: router
filtering:
  include_conditions: ['signal_type == "log"']
extraction:
  fields:
    timestamp: time_unix_nano
    severity_number: severity_number
    source_ip: 'has(attributes["source.address"]) ? attributes["source.address"] : null'
    destination_ip: 'has(attributes["destination.address"]) ? attributes["destination.address"] : null'
    source_port: 'has(attributes["source.port"]) ? attributes["source.port"] : null'
    destination_port: 'has(attributes["destination.port"]) ? attributes["destination.port"] : null'
    protocol: 'has(attributes["network.transport"]) ? attributes["network.transport"] : null'
    bytes: 'has(attributes["network.bytes"]) ? attributes["network.bytes"] : null'
    packets: 'has(attributes["network.packets"]) ? attributes["network.packets"] : null'
`
	engine, err := filter.New()
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := engine.CompileAndValidate(rule)
	if err != nil {
		t.Fatal(err)
	}
	raw := otlp.Event{ServiceName: "router", SignalType: "log", TimestampNano: 1789000000000000001, SeverityNumber: 9, Attributes: map[string]any{"source.address": "fd00::5", "destination.address": "192.0.2.2", "destination.port": int64(22), "network.transport": "TCP"}}
	result, err := candidate.Evaluate(Sanitize(raw))
	if err != nil {
		t.Fatal(err)
	}
	got := Project(result)
	if len(got) != 6 || got["timestamp"] != "1789000000000000001" || got["source_ip"] != "fd00::5" || got["destination_ip"] != "192.0.2.2" || got["destination_port"] != int64(22) || got["protocol"] != "tcp" {
		t.Fatalf("unexpected projection: %#v", got)
	}
}
