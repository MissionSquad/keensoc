package paired

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/MissionSquad/keensoc/internal/otlp"
)

// Suspect bodies are withheld in full: structured, escaped and multiline
// credentials must never survive a partial replacement.
var credentialBody = regexp.MustCompile(`(?is)(authorization|bearer\s|basic\s|password|passwd|pwd|secret|token|api[_ -]?key|credential|access[_ -]?key|session|cookie|connection[_ -]?string|signature|\bsig\b|\bauth\b|private[_ -]?key|-----BEGIN|[a-z][a-z0-9+.-]*://[^\s/@]+:[^\s/@]+@|eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)`)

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
		if validName(service) && len(c.captureServices) < 256 {
			c.captureServices[service] = true
		}
	}
	c.captureUntil = time.Now().Add(90 * time.Second)
}

// Evidence is called only after an approved CEL rule has matched. The input
// body is never added to the CEL activation, sampling or rule extraction.
func (c *Client) Evidence(original otlp.Event, fields map[string]any) map[string]any {
	out := Project(fields)
	if len(out) == 0 {
		return out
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
	inspect := body
	var value any
	if json.Unmarshal([]byte(body), &value) == nil {
		encoded, _ := json.Marshal(value)
		inspect = string(encoded)
		var walk func(any) string
		walk = func(v any) string {
			switch x := v.(type) {
			case string:
				return x
			case map[string]any:
				var b strings.Builder
				for k, v := range x {
					b.WriteString(k)
					b.WriteString(walk(v))
				}
				return b.String()
			case []any:
				var b strings.Builder
				for _, v := range x {
					b.WriteString(walk(v))
				}
				return b.String()
			}
			return ""
		}
		inspect += walk(value)
	}
	redacted := false
	if value != nil {
		var scrub func(any) any
		scrub = func(v any) any {
			switch x := v.(type) {
			case map[string]any:
				for k, v := range x {
					if credentialBody.MatchString(k) {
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
				if credentialBody.MatchString(x) {
					redacted = true
					return "[REDACTED]"
				}
				return x
			}
			return v
		}
		value = scrub(value)
		if redacted {
			encoded, _ := json.Marshal(value)
			body = string(encoded)
			out["log_redacted"] = true
		}
	} else if credentialBody.MatchString(inspect) || strings.Contains(body, `\u`) {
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
