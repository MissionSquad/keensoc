package paired

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/MissionSquad/keensoc/internal/filter"
	"github.com/MissionSquad/keensoc/internal/otlp"
)

func TestLogEvidence(t *testing.T) {
	c := &Client{}
	original := otlp.Event{ServiceName: "auth", SignalType: "log", Body: "login failed\npeer disconnected"}
	fields := map[string]any{"severity_number": 17}
	if c.Evidence(original, fields)["log_body"] != nil {
		t.Fatal("capture enabled before heartbeat")
	}
	c.setCapture([]string{"auth"})
	if c.Evidence(original, fields)["log_body"] != original.Body {
		t.Fatal("multiline lost")
	}
	for _, secret := range []string{"Authorization: Bearer example", "password=hidden", "https://name:hidden@example.com", "-----BEGIN PRIVATE KEY-----", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"} {
		original.Body = secret
		evidence := c.Evidence(original, fields)
		if evidence["log_body"] != "[REDACTED]" || evidence["log_redacted"] != true {
			t.Fatal("sensitive body retained")
		}
	}
	original.Body = `{"message":"login failed","nested":{"password":"hidden"}}`
	body := c.Evidence(original, fields)["log_body"].(string)
	if strings.Contains(body, "hidden") || !strings.Contains(body, "login failed") {
		t.Fatal("JSON redaction lost safe context")
	}
	for _, body := range []string{"session started", "auth failed", "token validation failed"} {
		original.Body = body
		if c.Evidence(original, fields)["log_body"] != body {
			t.Fatal("ordinary log redacted")
		}
	}
	original.Body = `{"password":"hidden","password":"also-hidden","message":"safe"}`
	if strings.Contains(c.Evidence(original, fields)["log_body"].(string), "hidden") {
		t.Fatal("duplicate credential key leaked")
	}
	original.Body = strings.Repeat("界", 4000)
	evidence := c.Evidence(original, fields)
	if len(evidence["log_body"].(string)) > 8192 || !utf8.ValidString(evidence["log_body"].(string)) || evidence["log_truncated"] != true {
		t.Fatal("invalid bound")
	}
	c.captureUntil = time.Now().Add(-time.Second)
	if c.Evidence(original, fields)["log_body"] != nil {
		t.Fatal("stale authorization")
	}
	c.setCapture(nil)
	if c.Evidence(original, fields)["log_body"] != nil {
		t.Fatal("revocation")
	}
}

func TestDecodedOTLPLogEvidence(t *testing.T) {
	var original otlp.Event
	receiver := otlp.NewReceiver(func(event otlp.Event) bool { original = event; return true })
	request := httptest.NewRequest("POST", "/v1/logs", strings.NewReader(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"auth"}}]},"scopeLogs":[{"logRecords":[{"severityNumber":17,"attributes":[{"key":"client.address","value":{"stringValue":"203.0.113.1"}}],"body":{"kvlistValue":{"values":[{"key":"message","value":{"stringValue":"login failed"}},{"key":"password","value":{"stringValue":"private-value"}}]}}}]}]}]}`))
	request.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	receiver.ServeHTTP(reply, request)
	if reply.Code != 200 {
		t.Fatal(reply.Code)
	}
	engine, _ := filter.New()
	rule, err := engine.CompileAndValidate(yaml)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{}
	c.setCapture([]string{"auth"})
	safe := Sanitize(original)
	if safe.Body != "" {
		t.Fatal("raw body leaked into CEL")
	}
	extracted, err := rule.Evaluate(safe)
	if err != nil || extracted == nil {
		t.Fatal("approved filtering failed", err)
	}
	outbound := c.Evidence(original, extracted)
	encoded, _ := json.Marshal(outbound)

	if strings.Contains(string(encoded), "private-value") || !strings.Contains(string(encoded), "login failed") {
		t.Fatal("outbound evidence invalid")
	}
}

func TestEscapedAndSignedCredentialsAreRedacted(t *testing.T) {
	c := &Client{}
	c.setCapture([]string{"auth"})
	for _, body := range []string{
		`request payload={\"password\":\"hidden\"}`,
		`request payload={\\\"password\\\":\\\"hidden\\\"}`,
		`https://example.invalid/download?sig=private-signature`,
		`signature=private-signature`,
		`connection_string=Server=example;Password=hidden`,
		`authorization=hidden`,
		`session_id=hidden`,
		`access_token=hidden`,
		`refresh_token=hidden`,
		`id_token=hidden`,
		`client_secret=hidden`,
		`db_password=hidden`,
	} {
		for _, structured := range []bool{false, true} {
			input := body
			if structured {
				encoded, _ := json.Marshal(map[string]any{"message": body, "neighbor": "useful"})
				input = string(encoded)
			}
			event := otlp.Event{ServiceName: "auth", SignalType: "log", Body: input}
			out := c.Evidence(event, map[string]any{"severity_number": 17})
			encoded, _ := json.Marshal(out)
			if out["log_redacted"] != true || strings.Contains(string(encoded), "hidden") || strings.Contains(string(encoded), "private-signature") {
				t.Fatalf("credential survived structured=%v", structured)
			}
			if structured && !strings.Contains(string(encoded), "useful") {
				t.Fatal("safe JSON neighbor removed")
			}
		}
	}
}

func TestDiagnosticJSONKeysSurvive(t *testing.T) {
	c := &Client{}
	c.setCapture([]string{"auth"})
	event := otlp.Event{ServiceName: "auth", SignalType: "log", Body: `{"author":"operator","signal":"log","message":"session started"}`}
	out := c.Evidence(event, map[string]any{"severity_number": 17})
	if out["log_redacted"] != nil {
		t.Fatal("ordinary diagnostic keys redacted")
	}
	for _, value := range []string{"operator", "log", "session started"} {
		if !strings.Contains(out["log_body"].(string), value) {
			t.Fatal("diagnostic context lost")
		}
	}
}
