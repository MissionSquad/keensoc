package paired

import (
	"github.com/MissionSquad/keensoc/internal/filter"
	"github.com/MissionSquad/keensoc/internal/otlp"
	"time"
)

// Run manual drafts alongside the installed rule for one heartbeat. Never
// retain inputs, modify evidence, or increment active filtering counters.
type previewCounts struct {
	Evaluated int `json:"evaluated"`
	Dropped   int `json:"dropped"`
	Routine   int `json:"routine"`
	Errors    int `json:"errors"`
}
type preview struct {
	result validation
	rule   *filter.CompiledServiceRule
	until  time.Time
}

func (c *Client) observeDraft(original, projected otlp.Event) {
	c.previewMu.Lock()
	defer c.previewMu.Unlock()
	p := c.previews[projected.ServiceName]
	if p == nil || projected.SignalType != "log" || p.result.Preview.Evaluated >= 100 || !time.Now().Before(p.until) {
		return
	}
	n := p.result.Preview
	n.Evaluated++
	message := c.FilterMessage(original)
	fields, err := p.rule.EvaluateWithMessage(projected, message)
	switch {
	case err != nil:
		n.Errors++
	case fields == nil:
		n.Dropped++
	case p.rule.RoutineRule(projected, message) != "":
		n.Routine++
	}
}
func (c *Client) proofs() []validation {
	c.previewMu.Lock()
	defer c.previewMu.Unlock()
	out := append([]validation(nil), c.validations...)
	for _, p := range c.previews {
		proof := p.result
		snapshot := *proof.Preview
		proof.Preview = &snapshot
		out = append(out, proof)
	}
	return out
}
