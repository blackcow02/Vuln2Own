// Package infer is the Nexus client: model_for lookup, concurrency limit,
// retries, strict JSON validation and the model_calls log.
package infer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// DefaultBaseURL is the Fireworks inference API endpoint.
const DefaultBaseURL = "https://api.fireworks.ai/inference/v1"

// DefaultMaxConcurrency is the number of calls in flight when MAX_CONCURRENCY
// is unset.
const DefaultMaxConcurrency = 32

// ErrBadOutput is returned when the model reply cannot be decoded strictly
// even after the retry.
var ErrBadOutput = errors.New("model reply was not valid JSON for the task schema")

// CallRecord is one logged model call (row in model_calls).
type CallRecord struct {
	Task             string
	ModelRequested   string
	ModelServed      string
	Routing          string // nexus-auto | pinned
	PromptTokens     int
	CompletionTokens int
	LatencyMs        int
	OK               bool
	Error            string
	StatusCode       int
	RunID            string
	CaseID           string
	SessionID        string
	TraceID          string
	RequestBody      string
	ResponseBody     string
}

// CallContext carries the run/case and Nexus session identity for model calls
// made under a context.
type CallContext struct {
	RunID     string
	CaseID    string
	SessionID string
}

type callCtxKey struct{}

// WithCallContext attaches run/case and Nexus session context to ctx. The
// SessionID is sent as x-fireworks-session-id on inference requests.
func WithCallContext(ctx context.Context, cc CallContext) context.Context {
	return context.WithValue(ctx, callCtxKey{}, cc)
}

// CallContextFrom returns the call context attached to ctx, if any.
func CallContextFrom(ctx context.Context) CallContext {
	cc, _ := ctx.Value(callCtxKey{}).(CallContext)
	return cc
}

// Logger records model calls. A nil Logger disables logging.
type Logger func(ctx context.Context, rec CallRecord) error

// Config configures the client.
type Config struct {
	APIKey         string
	BaseURL        string
	MaxConcurrency int
	ModelDefault   string
	TaskModels     map[string]string
	AllowedModels  []string
	HTTPClient     *http.Client
	Logger         Logger
	Sleep          func(time.Duration)
	// CapturePayloads stores the request body and response text on each
	// CallRecord (used by the dev tools drawer; off by default).
	CapturePayloads bool
}

// ConfigFromEnv reads the inference settings from the environment.
func ConfigFromEnv() Config {
	cfg := Config{
		APIKey:         strings.TrimSpace(os.Getenv("FIREWORKS_API_KEY")),
		BaseURL:        strings.TrimSpace(os.Getenv("FIREWORKS_BASE_URL")),
		ModelDefault:   strings.TrimSpace(os.Getenv("MODEL_DEFAULT")),
		TaskModels:     map[string]string{},
		AllowedModels:  splitList(os.Getenv("ALLOWED_MODELS")),
		MaxConcurrency: DefaultMaxConcurrency,
	}
	if v := strings.TrimSpace(os.Getenv("MAX_CONCURRENCY")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.MaxConcurrency = n
		}
	}
	for _, task := range []string{"fuzzy_merge", "owner", "priority", "reachability", "fix", "digest"} {
		if v := strings.TrimSpace(os.Getenv("MODEL_" + strings.ToUpper(task))); v != "" {
			cfg.TaskModels[task] = v
		}
	}
	return cfg
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Validate checks the configuration. Pins (any non-"auto" model) must be in
// the open-weight allowlist (ADR 0006).
func (c Config) Validate() error {
	if c.ModelDefault != "" && c.ModelDefault != "auto" && !c.allowed(c.ModelDefault) {
		return fmt.Errorf("MODEL_DEFAULT %q is not in the open-weight allowlist (set ALLOWED_MODELS)", c.ModelDefault)
	}
	for task, m := range c.TaskModels {
		if m != "" && m != "auto" && !c.allowed(m) {
			return fmt.Errorf("model %q for task %q is not in the open-weight allowlist (set ALLOWED_MODELS)", m, task)
		}
	}
	return nil
}

func (c Config) allowed(model string) bool {
	for _, a := range c.AllowedModels {
		if a == model {
			return true
		}
	}
	return false
}

// Client is the Fireworks/Nexus inference client.
type Client struct {
	cfg  Config
	http *http.Client
	sem  chan struct{}
}

// New validates cfg and returns a client.
func New(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = DefaultMaxConcurrency
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 120 * time.Second}
	}
	if cfg.Sleep == nil {
		cfg.Sleep = time.Sleep
	}
	return &Client{
		cfg:  cfg,
		http: cfg.HTTPClient,
		sem:  make(chan struct{}, cfg.MaxConcurrency),
	}, nil
}

// ModelFor implements the lookup rule: MODEL_<TASK> if set, else
// MODEL_DEFAULT, else "auto".
func (c *Client) ModelFor(task string) string {
	if m := strings.TrimSpace(c.cfg.TaskModels[task]); m != "" {
		return m
	}
	if m := strings.TrimSpace(c.cfg.ModelDefault); m != "" {
		return m
	}
	return "auto"
}

// EffectiveModels returns the model each known task will use, for startup logs.
func (c *Client) EffectiveModels() map[string]string {
	out := map[string]string{}
	for _, task := range []string{"fuzzy_merge", "owner", "priority", "reachability", "fix", "digest"} {
		out[task] = c.ModelFor(task)
	}
	return out
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type apiRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
}

type apiResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// Call sends system+user to the model for task, decodes the strict JSON reply
// into out (a pointer), retrying once with the decode error attached. On
// rate-limit (429) and server (5xx) errors it backs off and retries up to
// three attempts.
func (c *Client) Call(ctx context.Context, task, system, user string, out any) error {
	return c.CallValidated(ctx, task, system, user, out, nil)
}

// CallValidated is Call plus an optional semantic validator run after decode;
// a validation error triggers the same single retry with the error attached.
func (c *Client) CallValidated(ctx context.Context, task, system, user string, out any, validate func() error) error {
	if err := c.acquire(ctx); err != nil {
		return err
	}
	defer func() { <-c.sem }()

	model := c.ModelFor(task)
	messages := []chatMessage{
		{Role: "system", Content: system},
		{Role: "user", Content: user},
	}

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		content, err := c.do(ctx, task, model, messages)
		if err != nil {
			return err
		}
		messages = append(messages, chatMessage{Role: "assistant", Content: content})
		messages = append(messages, chatMessage{Role: "user", Content: "Your previous reply was not accepted. Return JSON only, matching the required schema exactly. No prose, no code fences."})

		clean := stripCodeFence(content)
		decodeErr := decodeStrict(clean, out)
		if decodeErr == nil && validate != nil {
			decodeErr = validate()
		}
		if decodeErr == nil {
			return nil
		}
		lastErr = fmt.Errorf("%w: %v", ErrBadOutput, decodeErr)
		// Attach the specific error to the retry prompt.
		messages[len(messages)-1].Content = fmt.Sprintf(
			"Your previous reply was not accepted: %v. Return JSON only, matching the required schema exactly. No prose, no code fences.",
			decodeErr)
	}
	return lastErr
}

func (c *Client) acquire(ctx context.Context) error {
	select {
	case c.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

const maxCapturedPayload = 64 << 10 // 64 KiB per request/response capture

func truncatePayload(s string) string {
	if len(s) <= maxCapturedPayload {
		return s
	}
	return s[:maxCapturedPayload] + "… (truncated)"
}

// do performs one HTTP request with transport-level retries for 429 and 5xx.
func (c *Client) do(ctx context.Context, task, model string, messages []chatMessage) (string, error) {
	body, err := json.Marshal(apiRequest{Model: model, Messages: messages, Temperature: 0})
	if err != nil {
		return "", err
	}
	capturedReq := ""
	if c.cfg.CapturePayloads {
		capturedReq = truncatePayload(string(body))
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			c.cfg.Sleep(backoff(attempt))
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/chat/completions", bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		if c.cfg.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
		}
		if cc := CallContextFrom(ctx); cc.SessionID != "" {
			req.Header.Set("x-fireworks-session-id", cc.SessionID)
		}

		start := time.Now()
		resp, err := c.http.Do(req)
		latency := int(time.Since(start).Milliseconds())
		if err != nil {
			c.log(ctx, CallRecord{Task: task, ModelRequested: model, Routing: routing(model), LatencyMs: latency, Error: err.Error(), RequestBody: capturedReq})
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			lastErr = err
			continue
		}
		traceID := resp.Header.Get("x-firerouter-trace-id")
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if readErr != nil {
			c.log(ctx, CallRecord{Task: task, ModelRequested: model, Routing: routing(model), LatencyMs: latency, StatusCode: resp.StatusCode, TraceID: traceID, Error: readErr.Error(), RequestBody: capturedReq})
			lastErr = readErr
			continue
		}

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			msg := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
			c.log(ctx, CallRecord{Task: task, ModelRequested: model, Routing: routing(model), LatencyMs: latency, StatusCode: resp.StatusCode, TraceID: traceID, Error: msg, RequestBody: capturedReq, ResponseBody: truncatePayload(string(data))})
			lastErr = fmt.Errorf("inference %s: %s", task, msg)
			if ra := retryAfter(resp.Header.Get("Retry-After")); ra > 0 {
				c.cfg.Sleep(ra)
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			msg := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
			c.log(ctx, CallRecord{Task: task, ModelRequested: model, Routing: routing(model), LatencyMs: latency, StatusCode: resp.StatusCode, TraceID: traceID, Error: msg, RequestBody: capturedReq, ResponseBody: truncatePayload(string(data))})
			return "", fmt.Errorf("inference %s: %s", task, msg)
		}

		var parsed apiResponse
		if err := json.Unmarshal(data, &parsed); err != nil {
			c.log(ctx, CallRecord{Task: task, ModelRequested: model, Routing: routing(model), LatencyMs: latency, StatusCode: resp.StatusCode, TraceID: traceID, Error: "decode response: " + err.Error(), RequestBody: capturedReq, ResponseBody: truncatePayload(string(data))})
			return "", fmt.Errorf("inference %s: decode response: %w", task, err)
		}
		served := parsed.Model
		if served == "" {
			served = model
		}
		respBody := ""
		if c.cfg.CapturePayloads {
			if len(parsed.Choices) > 0 {
				respBody = truncatePayload(parsed.Choices[0].Message.Content)
			} else {
				respBody = truncatePayload(string(data))
			}
		}
		c.log(ctx, CallRecord{
			Task:             task,
			ModelRequested:   model,
			ModelServed:      served,
			Routing:          routing(model),
			PromptTokens:     parsed.Usage.PromptTokens,
			CompletionTokens: parsed.Usage.CompletionTokens,
			LatencyMs:        latency,
			OK:               true,
			StatusCode:       resp.StatusCode,
			TraceID:          traceID,
			RequestBody:      capturedReq,
			ResponseBody:     respBody,
		})
		if len(parsed.Choices) == 0 {
			return "", fmt.Errorf("inference %s: response had no choices", task)
		}
		return parsed.Choices[0].Message.Content, nil
	}
	if lastErr == nil {
		lastErr = errors.New("inference failed")
	}
	return "", lastErr
}

func (c *Client) log(ctx context.Context, rec CallRecord) {
	if c.cfg.Logger == nil {
		return
	}
	cc := CallContextFrom(ctx)
	if cc.RunID != "" {
		rec.RunID = cc.RunID
	}
	if cc.CaseID != "" {
		rec.CaseID = cc.CaseID
	}
	if cc.SessionID != "" {
		rec.SessionID = cc.SessionID
	}
	_ = c.cfg.Logger(ctx, rec)
}

func routing(model string) string {
	if model == "auto" {
		return "nexus-auto"
	}
	return "pinned"
}

func backoff(attempt int) time.Duration {
	d := 500 * time.Millisecond << (attempt - 1)
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	return d
}

func retryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && secs > 0 {
		d := time.Duration(secs) * time.Second
		if d > 10*time.Second {
			d = 10 * time.Second
		}
		return d
	}
	return 0
}

func stripCodeFence(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, "```")
	return strings.TrimSpace(s)
}

func decodeStrict(data string, out any) error {
	dec := json.NewDecoder(strings.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("unexpected trailing data after JSON object")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("unexpected trailing data after JSON object")
	}
	return nil
}
