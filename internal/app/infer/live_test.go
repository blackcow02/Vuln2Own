package infer

import (
	"context"
	"os"
	"testing"
)

// TestLiveAutoCall makes one real call through Nexus Auto using the
// FIREWORKS_API_KEY environment variable. It is skipped unless
// INFER_LIVE_TEST=1, so normal test runs never spend credits.
func TestLiveAutoCall(t *testing.T) {
	if os.Getenv("INFER_LIVE_TEST") != "1" {
		t.Skip("set INFER_LIVE_TEST=1 to run the live Nexus Auto call")
	}
	cfg := ConfigFromEnv()
	if cfg.APIKey == "" {
		t.Fatal("FIREWORKS_API_KEY is not set")
	}
	var records []CallRecord
	cfg.Logger = func(_ context.Context, rec CallRecord) error {
		records = append(records, rec)
		return nil
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	var out struct {
		OK bool `json:"ok"`
	}
	system := `You are a connectivity test. Reply with JSON only, no prose and no code fences: {"ok":true}`
	if err := c.Call(context.Background(), "owner", system, "ping", &out); err != nil {
		t.Fatalf("live call: %v", err)
	}
	if !out.OK {
		t.Fatalf("reply = %+v, want ok true", out)
	}
	for _, rec := range records {
		t.Logf("call: task=%s requested=%s served=%s routing=%s tokens=%d/%d latency=%dms ok=%v",
			rec.Task, rec.ModelRequested, rec.ModelServed, rec.Routing,
			rec.PromptTokens, rec.CompletionTokens, rec.LatencyMs, rec.OK)
	}
	if len(records) == 0 || records[len(records)-1].ModelServed == "" {
		t.Fatal("no served model recorded")
	}
}
