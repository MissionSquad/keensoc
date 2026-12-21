package paired

import (
	"github.com/MissionSquad/keensoc/internal/otlp"
	"strconv"
	"strings"
	"unicode"
)

func validName(s string) bool {
	return s != "__proto__" && s != "constructor" && s != "prototype" && len(s) <= 256 && strings.TrimSpace(s) != "" && strings.IndexFunc(s, unicode.IsControl) < 0
}

func scalar(v any) bool {
	switch value := v.(type) {
	case int, int32, int64, uint64, float64, bool:
		return true
	case string:
		return len(value) <= 128 && strings.IndexFunc(value, unicode.IsControl) < 0
	}
	return false
}

func attributes(fields map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range fields {
		switch k {
		case "http.status_code", "http.response.status_code", "client.address", "enduser.id", "user.id", "host.name", "event.type", "event.outcome", "service.name":
			if scalar(v) {
				out[k] = v
			}
		default:
			if name, ok := networkAttributes[k]; ok {
				if normalized, valid := networkField(name, v); valid {
					out[k] = normalized
				}
			}
		}
	}
	return out
}

// Evaluate against the same projection used for learning. A generated expression
// must not bypass the field policy by aliasing raw body or credential attributes.
func Sanitize(event otlp.Event) otlp.Event {
	event.Body = ""
	event.Attributes = attributes(event.Attributes)
	event.ResourceAttrs = attributes(event.ResourceAttrs)
	return event
}

func legacyField(k string) bool {
	switch k {
	case "status_code", "severity_number", "timestamp", "source_ip", "user_id", "host", "event_type", "outcome":
		return true
	}
	return false
}

func allowedField(k string) bool {
	_, network := networkOutputs[k]
	return legacyField(k) || network
}

// JSON numbers outside the JavaScript safe integer range can collapse
// distinct nanoseconds. Convert exact integers before the outbox freezes
// the submission. Never promote an already rounded float to exact evidence.
func wireTimestamp(value any) any {
	const limit = 1<<53 - 1
	switch n := value.(type) {
	case int:
		if int64(n) > limit || int64(n) < -limit {
			return strconv.Itoa(n)
		}
	case int64:
		if n > limit || n < -limit {
			return strconv.FormatInt(n, 10)
		}
	case uint64:
		if n > limit {
			return strconv.FormatUint(n, 10)
		}
	}
	return value
}

func Project(fields map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range fields {
		if legacyField(k) && scalar(v) {
			if k == "timestamp" {
				v = wireTimestamp(v)
			}
			out[k] = v
		} else if normalized, ok := networkField(networkOutputs[k], v); ok {
			out[k] = normalized
		}
	}
	return out
}
