package paired

import (
	"context"
	"encoding/json"
	"github.com/MissionSquad/keensoc/internal/batcher"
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

func TestMatchedMessageSurvivesPlaceholderExtraction(t *testing.T) {
	c := &Client{}
	c.setCapture([]string{"auth"})
	original := otlp.Event{ServiceName: "auth", SignalType: "log", TimestampNano: 1800000000000000001, Body: "connection refused by upstream"}
	fields := map[string]any{"event_type": "log", "host": "unattributed", "status_code": 0, "outcome": "UNSET"}
	out := c.Evidence(original, fields)
	if out["timestamp"] != "1800000000000000001" || out["log_body"] != original.Body {
		t.Fatal("matched message or exact time lost")
	}
	for key := range fields {
		if _, ok := out[key]; ok {
			t.Fatal("synthetic placeholder retained", key)
		}
	}
	if c.Evidence(original, nil) != nil {
		t.Fatal("filtered event captured")
	}
	original.TimestampNano = 0
	out = c.Evidence(original, map[string]any{})
	if out["log_body"] != original.Body {
		t.Fatal("message depends on metadata")
	}
	original.Attributes = map[string]any{"event.type": "log", "host.name": "observed-host"}
	out = c.Evidence(original, fields)
	if out["event_type"] != "log" || out["host"] != "observed-host" {
		t.Fatal("observed source values removed")
	}
	c.setCapture(nil)
	original.TimestampNano = 1800000000000000001
	out = c.Evidence(original, fields)
	if out["log_body"] != nil {
		t.Fatal("disabled evidence captured")
	}
}

func TestApprovedResourceExtractionUsesObservedMetadata(t *testing.T) {
	engine, _ := filter.New()
	rule, err := engine.CompileAndValidate(`version: "1.0"
service_name: auth
filtering:
  include_conditions: ["severity_number >= 9"]
extraction:
  fields:
    host: 'resource_attrs["host.name"]'
    event_type: 'attributes["event.type"]'
    status_code: 'attributes["http.response.status_code"]'
    user_id: 'resource_attrs["user.id"]'
`)
	if err != nil {
		t.Fatal(err)
	}
	original := otlp.Event{ServiceName: "auth", SignalType: "log", SeverityNumber: 17, Body: "upstream failed", Attributes: map[string]any{"event.type": "connection_failure", "http.response.status_code": int64(503), "authorization": "private"}, ResourceAttrs: map[string]any{"host.name": "edge-a", "user.id": "operator", "secret": "private"}}
	safe := Sanitize(original)
	if safe.Body != "" || safe.Attributes["authorization"] != nil || safe.ResourceAttrs["secret"] != nil {
		t.Fatal("private data reached CEL")
	}
	fields, err := rule.Evaluate(safe)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{}
	c.setCapture([]string{"auth"})
	out := c.Evidence(original, fields)
	if out["host"] != "edge-a" || out["event_type"] != "connection_failure" || out["user_id"] != "operator" || out["status_code"] != int64(503) || out["log_body"] != "upstream failed" {
		t.Fatal("observed resource/log data lost", out)
	}
}

func TestLegacySelectedPlaceholdersRecoverObservedValues(t *testing.T) {
	c := &Client{}
	original := otlp.Event{SignalType: "log", SeverityNumber: 21, Attributes: map[string]any{"event.type": "login_failure", "http.status_code": int64(401), "host.name": map[string]any{"nested": "invalid"}}, ResourceAttrs: map[string]any{"host.name": "actual-host", "event.outcome": "failure"}}
	out := c.Evidence(original, map[string]any{"event_type": "log", "host": "unattributed", "status_code": 0, "outcome": "UNSET", "severity_number": 0})
	if out["event_type"] != "login_failure" || out["host"] != "actual-host" || out["status_code"] != int64(401) || out["outcome"] != "failure" || out["severity_number"] != int32(21) {
		t.Fatal("observed values not recovered", out)
	}
	if got := c.Evidence(original, map[string]any{"severity_number": 9}); got["host"] != nil || got["status_code"] != nil {
		t.Fatal("unselected field added")
	}
	if err := c.Batch(context.Background(), batcher.Payload{Service: "auth", Events: []map[string]any{{"log_body": "body only"}}}); err != nil {
		t.Fatal(err)
	}
}

func TestCELNullFallbackOmitsMissingFields(t *testing.T) {
	engine, _ := filter.New()
	rule, err := engine.CompileAndValidate(`version: "1.0"
service_name: auth
filtering:
  include_conditions: ["true"]
extraction:
  fields:
    host: 'resource_attrs["host.name"]'
    status_code: "'http.status_code' in attributes ? attributes['http.status_code'] : null"
    user_id: "'user.id' in attributes ? attributes['user.id'] : null"
`)
	if err != nil {
		t.Fatal(err)
	}
	original := otlp.Event{SignalType: "log", ResourceAttrs: map[string]any{"host.name": "actual-host"}, Attributes: map[string]any{}}
	fields, err := rule.Evaluate(Sanitize(original))
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{}
	out := c.Evidence(original, fields)
	if out["host"] != "actual-host" || len(out) != 1 {
		t.Fatal("null fallback retained or real metadata lost", out)
	}
}

func TestFilterMessageIsServiceScopedAndNeverExtracted(t *testing.T) {
	c := &Client{}
	c.setCapture([]string{"worker"})
	engine, err := filter.New()
	if err != nil {
		t.Fatal(err)
	}
	const src = `version: "1.0"
service_name: worker
filtering:
  include_conditions: ["signal_type == 'log'"]
  exclude_conditions: ["severity_number <= 9 && log_message.matches('^scheduled probe [0-9]+$')"]
extraction:
  fields:
    timestamp: time_unix_nano
    host: body
`
	r, err := engine.CompileAndValidate(src)
	if err != nil || !r.UsesLogMessage {
		t.Fatal(err)
	}
	if _, err = engine.CompileAndValidate(strings.Replace(src, "host: body", "host: log_message", 1)); err == nil {
		t.Fatal("log_message allowed in extraction")
	}
	ev := otlp.Event{ServiceName: "worker", SignalType: "log", Body: "scheduled probe 7", SeverityNumber: 9}
	eval := func() map[string]any {
		f, err := r.EvaluateWithMessage(c.Prepare(ev), c.FilterMessage(ev))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if eval() != nil {
		t.Fatal("approved exclusion did not match")
	}
	ev.SeverityNumber = 17
	if fields := eval(); fields == nil || fields["host"] != "" {
		t.Fatal("warning lost or message leaked")
	}
	ev.SeverityNumber = 9
	for _, s := range []string{"scheduled probe 7 attack", "scheduled probe 7 password=hidden", strings.Repeat("x", 8193), `{"password":"hidden"}`} {
		ev.Body = s
		if eval() == nil {
			t.Fatal("inexact log matched")
		}
		if s != "scheduled probe 7 attack" && c.FilterMessage(ev) != "" {
			t.Fatal("sensitive or partial message exposed")
		}
	}
	ev.Body = "scheduled probe 7"
	ev.ServiceName = "other"
	if c.FilterMessage(ev) != "" {
		t.Fatal("other service")
	}
	ev.ServiceName = "worker"
	c.setCapture(nil)
	if eval() == nil {
		t.Fatal("capture revocation ignored")
	}
}

func TestRoutineFilterBindsToRuleAndDoesNotDrop(t *testing.T) {
	const src = `version: "1.0"
service_name: reports
filtering:
  include_conditions: ["signal_type == 'log'"]
  routine_conditions: ["severity_number <= 9 && log_message == 'daily report complete'"]
extraction:
  fields: {timestamp: time_unix_nano}
`
	engine, _ := filter.New()
	r, err := engine.CompileAndValidate(src)
	if err != nil {
		t.Fatal(err)
	}
	event := otlp.Event{SignalType: "log", ServiceName: "reports", SeverityNumber: 9}
	msg := "daily report complete"
	if r.RoutineRule(event, msg) != digest(src) {
		t.Fatal("marker not bound to service rule")
	}
	if got, err := r.EvaluateWithMessage(event, msg); err != nil || got == nil {
		t.Fatal("routine row lost")
	}
	if r.RoutineRule(event, "") != "" || r.RoutineRule(event, msg+" rejected") != "" {
		t.Fatal("unreviewed input marked routine")
	}
	event.SeverityNumber = 17
	if r.RoutineRule(event, msg) != "" {
		t.Fatal("severity mismatch")
	}
	event.ServiceName = "other"
	event.SeverityNumber = 9
	if r.RoutineRule(event, msg) != "" {
		t.Fatal("unrelated service")
	}
}

func TestDraftCountsIsolated(t *testing.T) {
	c := &Client{}
	c.setCapture([]string{"worker"})
	e, _ := filter.New()
	rule, err := e.CompileAndValidate("version: \"1.0\"\nservice_name: worker\nfiltering:\n  include_conditions: [\"signal_type == 'log'\"]\n  exclude_conditions: [\"log_message == 'probe'\"]\n  routine_conditions: [\"log_message == 'ok'\"]\nextraction:\n  fields:\n    timestamp: time_unix_nano\n")
	if err != nil {
		t.Fatal(err)
	}
	c.previews = map[string]*preview{"worker": {validation{Preview: &previewCounts{}}, rule, time.Now().Add(time.Minute)}}
	for _, v := range []string{"probe", "ok", "alert"} {
		c.Prepare(otlp.Event{ServiceName: "worker", SignalType: "log", Body: v})
	}
	snapshot := c.proofs()
	for i := 0; i < 110; i++ {
		c.Prepare(otlp.Event{ServiceName: "worker", SignalType: "log", Body: "probe"})
	}
	if *snapshot[0].Preview != (previewCounts{3, 1, 1, 0}) || c.proofs()[0].Preview.Evaluated != 100 || c.Dropped.Load() != 0 {
		t.Fatal("preview leaked or miscounted events")
	}
}
