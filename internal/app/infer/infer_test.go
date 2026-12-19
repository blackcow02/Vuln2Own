package infer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testOut struct {
	OK  bool   `json:"ok"`
	Msg string `json:"msg"`
}

func writeReply(w http.ResponseWriter, model, content string, promptTok, compTok int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"model":   model,
		"choices": []map[string]any{{"message": map[string]any{"content": content}}},
		"usage":   map[string]any{"prompt_tokens": promptTok, "completion_tokens": compTok},
	})
}

func newTestClient(t *testing.T, handler http.HandlerFunc, mutate func(*Config)) (*Client, *[]CallRecord) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	var mu sync.Mutex
	var records []CallRecord
	cfg := Config{
		APIKey:  "test-key",
		BaseURL: srv.URL,
		Logger: func(_ context.Context, rec CallRecord) error {
			mu.Lock()
			records = append(records, rec)
			mu.Unlock()
			return nil
		},
		Sleep: func(time.Duration) {},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	return c, &records
}

func TestCallSuccessAndLogging(t *testing.T) {
	var gotAuth, gotPath, gotModel string
	c, records := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		var req apiRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotModel = req.Model
		if req.Temperature != 0 {
			t.Errorf("temperature = %v, want 0", req.Temperature)
		}
		if len(req.Messages) != 2 || req.Messages[0].Role != "system" || req.Messages[1].Role != "user" {
			t.Errorf("messages = %+v", req.Messages)
		}
		writeReply(w, "accounts/fireworks/models/llama-v3p1-8b-instruct", `{"ok":true,"msg":"hi"}`, 11, 7)
	}, nil)

	var out testOut
	if err := c.Call(context.Background(), "owner", "sys", "usr", &out); err != nil {
		t.Fatalf("call: %v", err)
	}
	if !out.OK || out.Msg != "hi" {
		t.Fatalf("out = %+v", out)
	}
	if gotAuth != "Bearer test-key" || gotPath != "/chat/completions" || gotModel != "auto" {
		t.Fatalf("request auth=%q path=%q model=%q", gotAuth, gotPath, gotModel)
	}
	if len(*records) != 1 {
		t.Fatalf("records = %d, want 1", len(*records))
	}
	rec := (*records)[0]
	if rec.Task != "owner" || rec.ModelRequested != "auto" || rec.ModelServed != "accounts/fireworks/models/llama-v3p1-8b-instruct" ||
		rec.Routing != "nexus-auto" || rec.PromptTokens != 11 || rec.CompletionTokens != 7 || !rec.OK {
		t.Fatalf("record = %+v", rec)
	}
}

func TestCodeFenceStripped(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeReply(w, "m", "```json\n{\"ok\":true,\"msg\":\"x\"}\n```", 1, 1)
	}, nil)
	var out testOut
	if err := c.Call(context.Background(), "owner", "s", "u", &out); err != nil {
		t.Fatalf("call: %v", err)
	}
	if !out.OK || out.Msg != "x" {
		t.Fatalf("out = %+v", out)
	}
}

func TestStrictDecodeRetriesOnce(t *testing.T) {
	var calls int32
	c, records := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			writeReply(w, "m", `{"ok":true,"extra":1}`, 5, 5)
			return
		}
		var req apiRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		last := req.Messages[len(req.Messages)-1]
		if !strings.Contains(last.Content, "unknown field") {
			t.Errorf("retry prompt missing decode error: %q", last.Content)
		}
		if len(req.Messages) != 4 || req.Messages[2].Role != "assistant" {
			t.Errorf("retry messages = %+v", req.Messages)
		}
		writeReply(w, "m", `{"ok":true,"msg":"fixed"}`, 5, 5)
	}, nil)

	var out testOut
	if err := c.Call(context.Background(), "owner", "s", "u", &out); err != nil {
		t.Fatalf("call: %v", err)
	}
	if !out.OK || out.Msg != "fixed" {
		t.Fatalf("out = %+v", out)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
	if len(*records) != 2 {
		t.Fatalf("records = %d, want 2", len(*records))
	}
}

func TestBadOutputFailsAfterRetry(t *testing.T) {
	var calls int32
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		writeReply(w, "m", `{"ok":true,"extra":1}`, 5, 5)
	}, nil)

	var out testOut
	err := c.Call(context.Background(), "owner", "s", "u", &out)
	if !errors.Is(err, ErrBadOutput) {
		t.Fatalf("err = %v, want ErrBadOutput", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
}

func TestRateLimitRetries(t *testing.T) {
	var calls int32
	c, records := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) <= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		writeReply(w, "m", `{"ok":true,"msg":"ok"}`, 2, 2)
	}, nil)

	var out testOut
	if err := c.Call(context.Background(), "owner", "s", "u", &out); err != nil {
		t.Fatalf("call: %v", err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
	if len(*records) != 3 {
		t.Fatalf("records = %d, want 3", len(*records))
	}
	if (*records)[0].OK || (*records)[1].OK || !(*records)[2].OK {
		t.Fatalf("OK flags = %v %v %v", (*records)[0].OK, (*records)[1].OK, (*records)[2].OK)
	}
}

func TestServerErrorExhausts(t *testing.T) {
	var calls int32
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`bad gateway`))
	}, nil)

	var out testOut
	if err := c.Call(context.Background(), "owner", "s", "u", &out); err == nil {
		t.Fatal("expected error")
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
}

func TestPinnedModelValidationAndRouting(t *testing.T) {
	pinned := "accounts/fireworks/models/llama-v3p1-70b-instruct"
	var gotModel string
	c, records := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var req apiRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotModel = req.Model
		writeReply(w, pinned, `{"ok":true,"msg":"ok"}`, 1, 1)
	}, func(cfg *Config) {
		cfg.TaskModels = map[string]string{"owner": pinned}
		cfg.AllowedModels = []string{pinned}
	})

	if c.ModelFor("owner") != pinned || c.ModelFor("priority") != "auto" {
		t.Fatalf("ModelFor: owner=%q priority=%q", c.ModelFor("owner"), c.ModelFor("priority"))
	}
	var out testOut
	if err := c.Call(context.Background(), "owner", "s", "u", &out); err != nil {
		t.Fatalf("call: %v", err)
	}
	if gotModel != pinned {
		t.Fatalf("request model = %q, want pinned", gotModel)
	}
	if (*records)[0].Routing != "pinned" {
		t.Fatalf("routing = %q, want pinned", (*records)[0].Routing)
	}

	// A pin not in the allowlist refuses to start.
	_, err := New(Config{TaskModels: map[string]string{"owner": pinned}})
	if err == nil {
		t.Fatal("expected validation error for disallowed pin")
	}
}

func TestConcurrencyLimit(t *testing.T) {
	var inFlight, maxInFlight int32
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		cur := atomic.AddInt32(&inFlight, 1)
		for {
			m := atomic.LoadInt32(&maxInFlight)
			if cur <= m || atomic.CompareAndSwapInt32(&maxInFlight, m, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		writeReply(w, "m", `{"ok":true,"msg":"ok"}`, 1, 1)
	}, func(cfg *Config) {
		cfg.MaxConcurrency = 2
	})

	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out testOut
			errs <- c.Call(context.Background(), "owner", "s", "u", &out)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("call: %v", err)
		}
	}
	if maxInFlight > 2 {
		t.Fatalf("max in flight = %d, want <= 2", maxInFlight)
	}
}

func TestValidateRetry(t *testing.T) {
	var calls int32
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		writeReply(w, "m", `{"ok":true,"msg":"ok"}`, 1, 1)
	}, nil)

	var out testOut
	var validations int32
	err := c.CallValidated(context.Background(), "owner", "s", "u", &out, func() error {
		if atomic.AddInt32(&validations, 1) == 1 {
			return errors.New("semantic check failed")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if calls != 2 || validations != 2 {
		t.Fatalf("calls=%d validations=%d, want 2 and 2", calls, validations)
	}
}

func TestCallSessionHeadersTraceAndErrors(t *testing.T) {
	var gotSession string
	c, records := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotSession = r.Header.Get("x-fireworks-session-id")
		if strings.Contains(r.Header.Get("Authorization"), "bad") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad key"}`))
			return
		}
		w.Header().Set("x-firerouter-trace-id", "trace-abc-123")
		writeReply(w, "model-x", `{"ok":true,"msg":"hi"}`, 5, 3)
	}, nil)

	ctx := WithCallContext(context.Background(), CallContext{
		RunID: "run-1", CaseID: "case-1", SessionID: "vuln2own:run-1:case-1",
	})
	var out testOut
	if err := c.Call(ctx, "owner", "sys", "usr", &out); err != nil {
		t.Fatalf("call: %v", err)
	}
	if gotSession != "vuln2own:run-1:case-1" {
		t.Fatalf("session header = %q", gotSession)
	}
	rec := (*records)[len(*records)-1]
	if !rec.OK || rec.StatusCode != 200 || rec.TraceID != "trace-abc-123" ||
		rec.RunID != "run-1" || rec.CaseID != "case-1" || rec.SessionID != "vuln2own:run-1:case-1" {
		t.Fatalf("record = %+v", rec)
	}

	// A non-retryable HTTP error records status and error text.
	bad, badRecords := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid key"}`))
	}, nil)
	if err := bad.Call(ctx, "fix", "sys", "usr", &out); err == nil {
		t.Fatal("expected error")
	}
	erec := (*badRecords)[0]
	if erec.OK || erec.StatusCode != 401 || !strings.Contains(erec.Error, "HTTP 401") || erec.RunID != "run-1" {
		t.Fatalf("error record = %+v", erec)
	}
}

func TestCapturePayloads(t *testing.T) {
	c, records := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeReply(w, "model-x", `{"ok":true,"msg":"payload-hi"}`, 5, 3)
	}, func(cfg *Config) { cfg.CapturePayloads = true })
	var out testOut
	if err := c.Call(context.Background(), "owner", "sys-prompt", "user-msg", &out); err != nil {
		t.Fatalf("call: %v", err)
	}
	rec := (*records)[0]
	if !strings.Contains(rec.RequestBody, "sys-prompt") || !strings.Contains(rec.RequestBody, "user-msg") {
		t.Fatalf("request payload = %q", rec.RequestBody)
	}
	if rec.ResponseBody != `{"ok":true,"msg":"payload-hi"}` {
		t.Fatalf("response payload = %q", rec.ResponseBody)
	}

	off, offRecords := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		writeReply(w, "model-x", `{"ok":true}`, 1, 1)
	}, nil)
	if err := off.Call(context.Background(), "owner", "sys", "usr", &out); err != nil {
		t.Fatal(err)
	}
	if (*offRecords)[0].RequestBody != "" || (*offRecords)[0].ResponseBody != "" {
		t.Fatalf("payloads captured when disabled: %+v", (*offRecords)[0])
	}
}
