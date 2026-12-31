package paired

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/MissionSquad/keensoc/internal/otlp"
)

// Suspect bodies are withheld in full: structured, escaped and multiline
// credentials must never survive a partial replacement.
const credentialNames = `authorization|password|passwd|pwd|secret|token|api[_ -]?key|credential|access[_ -]?(?:key|token)|cookie|connection[_ -]?string|signature|session[_ -]?(?:id|key|token)|private[_ -]?key`

var credentialKey = regexp.MustCompile(`(?i)(?:` + credentialNames + `|^auth$|^sig$)`)
var credentialBody = regexp.MustCompile(`(?is)(bearer\s+\S+|basic\s+\S+|(?:\b|_)(?:` + credentialNames + `|auth|sig)\s*["']?\s*[:=]\s*\S+|-----BEGIN|[a-z][a-z0-9+.-]*://[^\s/@]+:[^\s/@]+@|eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)`)

// Inspect escaped fragments conservatively even when they are embedded in
// ordinary text rather than a complete JSON document. Removing escape slashes
// for detection covers arbitrarily nested quoted JSON without forwarding its
// decoded form. Unresolved Unicode escapes are ambiguous and withheld.
func sensitiveText(value string) bool {
	return strings.Contains(value, `\u`) || credentialBody.MatchString(strings.ReplaceAll(value, `\`, ""))
}

func (c *Client) logAllowed(service string) bool {
	c.captureMu.RLock()
	defer c.captureMu.RUnlock()
	return time.Now().Before(c.captureUntil) && c.captureServices[service]
}

func (c *Client) setCapture(services []string) {
	c.captureMu.Lock()
	defer c.captureMu.Unlock()
	c.captureServices = map[string]bool{}
	for _, service := range services {
		if validName(service) {
			c.captureServices[service] = true
		}
	}
	c.captureUntil = time.Now().Add(90 * time.Second)
}

// FilterMessage returns only complete, non-sensitive captured messages.
// Missing, expired, redacted or oversized evidence cannot match a non-empty rule.
func (c *Client) FilterMessage(original otlp.Event) string {
	if original.SignalType != "log" || !c.logAllowed(original.ServiceName) || !utf8.ValidString(original.Body) {
		return ""
	}
	fields := map[string]any{}
	c.addLog(fields, original.Body)
	if fields["log_redacted"] == true || fields["log_truncated"] == true {
		return ""
	}
	message, _ := fields["log_body"].(string)
	return message
}

// Evidence is called only after an approved CEL rule has matched. The original
// body remains inaccessible to sampling and rule extraction.
func (c *Client) Evidence(original otlp.Event, fields map[string]any) map[string]any {
	if fields == nil {
		return nil
	}
	out := Project(fields)
	safe := Sanitize(original)
	recoverSelected := func(field string, keys ...string) {
		delete(out, field)
		for _, key := range keys {
			for _, source := range []map[string]any{safe.Attributes, safe.ResourceAttrs} {
				value, ok := source[key]
				if !ok || !scalar(value) {
					continue
				}
				if field == "status_code" {
					n, valid := unsignedField(value, 999)
					if valid && n >= 100 {
						out[field] = value
						return
					}
					continue
				}
				text, valid := value.(string)
				if !valid || strings.TrimSpace(text) == "" {
					continue
				}
				normalized := strings.ToLower(strings.TrimSpace(text))
				if normalized == "unknown" || normalized == "unset" || normalized == "unattributed" {
					continue
				}
				out[field] = text
				return
			}
		}
	}
	for key, value := range out {
		text, _ := value.(string)
		placeholder := strings.ToLower(strings.TrimSpace(text))
		switch key {
		case "host":
			if placeholder == "unattributed" || placeholder == "unknown" || placeholder == "" {
				recoverSelected(key, "host.name")
			}
		case "event_type":
			if placeholder == "log" || placeholder == "unknown" || placeholder == "" {
				recoverSelected(key, "event.type")
			}
		case "outcome":
			if placeholder == "unset" || placeholder == "unknown" || placeholder == "" {
				recoverSelected(key, "event.outcome")
			}
		case "status_code":
			if n, ok := unsignedField(value, 999); !ok || n < 100 {
				recoverSelected(key, "http.response.status_code", "http.status_code")
			}
		case "severity_number":
			if n, ok := unsignedField(value, 24); !ok || n == 0 {
				delete(out, key)
				if original.SeverityNumber > 0 && original.SeverityNumber <= 24 {
					out[key] = original.SeverityNumber
				}
			}
		}
	}
	// A matched log remains useful when the generated metadata only contained
	// placeholders. Carry exact source timing; never invent a timestamp/status.
	if len(out) == 0 && original.SignalType == "log" {
		if original.TimestampNano > 0 {
			out["timestamp"] = wireTimestamp(original.TimestampNano)
		}
		if original.SeverityNumber > 0 && original.SeverityNumber <= 24 {
			out["severity_number"] = original.SeverityNumber
		}
	}
	if original.SignalType != "log" || !c.logAllowed(original.ServiceName) {
		return out
	}
	c.addLog(out, original.Body)
	return out
}
func (c *Client) addLog(out map[string]any, body string) {
	if strings.TrimSpace(body) == "" {
		return
	}
	body = strings.ToValidUTF8(body, "�")
	// Decode JSON escapes before detecting credentials. If decoding fails, the
	// conservative text matcher still applies (including escaped key names).
	var value any
	decoder := json.NewDecoder(bytes.NewBufferString(body))
	decoder.UseNumber()
	parsed := decoder.Decode(&value) == nil
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		parsed = false
	}
	redacted := false
	if parsed {
		var scrub func(any) any
		scrub = func(v any) any {
			switch x := v.(type) {
			case map[string]any:
				for k, v := range x {
					if credentialKey.MatchString(k) {
						x[k] = "[REDACTED]"
						redacted = true
					} else {
						x[k] = scrub(v)
					}
				}
				return x
			case []any:
				for i, v := range x {
					x[i] = scrub(v)
				}
				return x
			case string:
				if sensitiveText(x) {
					redacted = true
					return "[REDACTED]"
				}
				return x
			}
			return v
		}
		value = scrub(value)
		encoded, _ := json.Marshal(value)
		body = string(encoded)
		if redacted {
			out["log_redacted"] = true
		}
	} else if sensitiveText(body) {
		body = "[REDACTED]"
		out["log_redacted"] = true
	}
	if len(body) > 8192 {
		body = body[:8192]
		for !utf8.ValidString(body) {
			body = body[:len(body)-1]
		}
		out["log_truncated"] = true
	}
	out["log_body"] = body
}
