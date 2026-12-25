package shadow

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

const maxShadowResponseBytes = 4 << 20 // 4 MiB

// PoolConfig configures the non-blocking async shadow-replay worker pool.
type PoolConfig struct {
	TargetURL          string
	SampleRate         float64
	Workers            int
	QueueSize          int
	RequestTimeout     time.Duration
	AgreementThreshold float64
	HTTPClient         *http.Client
	// RandFloat overrides random sampling in [0.0, 1.0) for deterministic tests.
	RandFloat func() float64
}

func (c PoolConfig) withDefaults() PoolConfig {
	c.TargetURL = strings.TrimRight(strings.TrimSpace(c.TargetURL), "/")
	if c.SampleRate < 0 {
		c.SampleRate = 0
	}
	if c.SampleRate > 1 {
		c.SampleRate = 1
	}
	if c.Workers <= 0 {
		c.Workers = 4
	}
	if c.QueueSize <= 0 {
		c.QueueSize = 128
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 5 * time.Second
	}
	if c.AgreementThreshold <= 0 || c.AgreementThreshold > 1 {
		c.AgreementThreshold = 0.5
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{
			Timeout: c.RequestTimeout,
			Transport: &http.Transport{
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     60 * time.Second,
			},
		}
	}
	if c.RandFloat == nil {
		c.RandFloat = rand.Float64
	}
	return c
}

// Job is a self-contained snapshot of a primary request/response pair queued for
// asynchronous shadow replay.
type Job struct {
	Method         string
	Path           string
	RawQuery       string
	Headers        http.Header
	RequestBody    []byte
	PrimaryStatus  int
	PrimaryBody    []byte
	PrimaryLatency time.Duration
	TenantID       string
	Model          string
}

// AgreementResult summarizes structural JSON schema and semantic content agreement
// between primary and shadow responses.
type AgreementResult struct {
	StatusMatch   bool    `json:"status_match"`
	JSONValid     bool    `json:"json_valid"`
	SchemaMatch   bool    `json:"schema_match"`
	SemanticScore float64 `json:"semantic_score"`
	Agreed        bool    `json:"agreed"`
}

// PoolMetrics exposes thread-safe telemetry for /edge/metrics.
type PoolMetrics struct {
	Enabled              bool    `json:"enabled"`
	TargetURL            string  `json:"target_url"`
	SampleRate           float64 `json:"sample_rate"`
	Workers              int     `json:"workers"`
	QueueSize            int     `json:"queue_size"`
	QueueDepth           int     `json:"queue_depth"`
	Submitted            uint64  `json:"submitted"`
	Sampled              uint64  `json:"sampled"`
	Enqueued             uint64  `json:"enqueued"`
	Dropped              uint64  `json:"dropped"`
	Completed            uint64  `json:"completed"`
	Errors               uint64  `json:"errors"`
	StatusMatches        uint64  `json:"status_matches"`
	SchemaMatches        uint64  `json:"schema_matches"`
	SchemaMismatches     uint64  `json:"schema_mismatches"`
	AgreedCount          uint64  `json:"agreed_count"`
	SchemaAgreementRate  float64 `json:"schema_agreement_rate"`
	SemanticAgreementAvg float64 `json:"semantic_agreement_avg"`
	AvgShadowLatencyMs   float64 `json:"avg_shadow_latency_ms"`
}

// SubmitStatus indicates the immediate non-blocking outcome of Submit.
type SubmitStatus string

const (
	SubmitSkipped  SubmitStatus = "skipped"
	SubmitEnqueued SubmitStatus = "enqueued"
	SubmitDropped  SubmitStatus = "dropped"
)

// Pool executes sampled shadow traffic asynchronously using a fixed worker pool
// and a bounded channel. When the queue is full, new jobs are dropped immediately
// so caller tail latency is never impacted.
type Pool struct {
	cfg     PoolConfig
	enabled bool
	queue   chan Job

	stopOnce sync.Once
	stopCh   chan struct{}
	closed   atomic.Bool
	wg       sync.WaitGroup

	// Lock-free submission counters
	submitted atomic.Uint64
	sampled   atomic.Uint64
	enqueued  atomic.Uint64
	dropped   atomic.Uint64

	// Agreement & latency aggregates
	statsMu         sync.Mutex
	completed       uint64
	errors          uint64
	statusMatches   uint64
	schemaMatches   uint64
	schemaMismatch  uint64
	agreedCount     uint64
	semanticSum     float64
	shadowLatencyNs int64
}

// NewPool starts a bounded async shadow-replay pool. If TargetURL is empty or
// SampleRate == 0, the pool starts in disabled (no-op) mode without spawning goroutines.
func NewPool(cfg PoolConfig) *Pool {
	resolved := cfg.withDefaults()
	enabled := resolved.TargetURL != "" && resolved.SampleRate > 0

	p := &Pool{
		cfg:     resolved,
		enabled: enabled,
		stopCh:  make(chan struct{}),
	}
	if !enabled {
		return p
	}

	p.queue = make(chan Job, resolved.QueueSize)
	for range resolved.Workers {
		p.wg.Add(1)
		go p.worker()
	}
	return p
}

// Enabled reports whether shadow replay is active.
func (p *Pool) Enabled() bool {
	return p.enabled
}

// Submit attempts a strictly non-blocking enqueue of a shadow job.
// It NEVER blocks on network I/O or full queues.
func (p *Pool) Submit(job Job) SubmitStatus {
	p.submitted.Add(1)
	if !p.enabled || p.closed.Load() {
		return SubmitSkipped
	}
	if p.cfg.SampleRate < 1.0 && p.cfg.RandFloat() >= p.cfg.SampleRate {
		return SubmitSkipped
	}
	p.sampled.Add(1)

	select {
	case p.queue <- job:
		p.enqueued.Add(1)
		return SubmitEnqueued
	default:
		p.dropped.Add(1)
		return SubmitDropped
	}
}

// Close gracefully stops workers and waits up to ctx for in-flight shadow requests.
func (p *Pool) Close(ctx context.Context) {
	p.closed.Store(true)
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})

	if !p.enabled {
		return
	}

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (p *Pool) worker() {
	defer p.wg.Done()
	for {
		select {
		case <-p.stopCh:
			return
		case job := <-p.queue:
			p.execute(job)
		}
	}
}

func (p *Pool) execute(job Job) {
	ctx, cancel := context.WithTimeout(context.Background(), p.cfg.RequestTimeout)
	defer cancel()

	// Cancel in-flight request quickly if pool is shutting down.
	go func() {
		select {
		case <-p.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()

	target := p.cfg.TargetURL + job.Path
	if job.RawQuery != "" {
		target += "?" + job.RawQuery
	}

	req, err := http.NewRequestWithContext(ctx, job.Method, target, bytes.NewReader(job.RequestBody))
	if err != nil {
		p.recordError()
		return
	}

	for k, vals := range job.Headers {
		if isHopByHopHeader(k) {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("X-TokenForge-Shadow-Replay", "true")

	start := time.Now()
	resp, err := p.cfg.HTTPClient.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		p.recordError()
		return
	}
	defer resp.Body.Close()

	shadowBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxShadowResponseBytes))
	if readErr != nil {
		p.recordError()
		return
	}

	agreement := CompareResponses(
		job.PrimaryStatus,
		job.PrimaryBody,
		resp.StatusCode,
		shadowBody,
		p.cfg.AgreementThreshold,
	)

	p.statsMu.Lock()
	p.completed++
	p.shadowLatencyNs += elapsed.Nanoseconds()
	if agreement.StatusMatch {
		p.statusMatches++
	}
	if agreement.SchemaMatch {
		p.schemaMatches++
	} else {
		p.schemaMismatch++
	}
	if agreement.Agreed {
		p.agreedCount++
	}
	p.semanticSum += agreement.SemanticScore
	p.statsMu.Unlock()
}

func (p *Pool) recordError() {
	p.statsMu.Lock()
	p.errors++
	p.statsMu.Unlock()
}

// Metrics returns a thread-safe snapshot of shadow pool execution and agreement rates.
func (p *Pool) Metrics() PoolMetrics {
	qDepth := 0
	if p.queue != nil {
		qDepth = len(p.queue)
	}

	p.statsMu.Lock()
	completed := p.completed
	errs := p.errors
	statusMatches := p.statusMatches
	schemaMatches := p.schemaMatches
	schemaMismatch := p.schemaMismatch
	agreed := p.agreedCount
	semanticSum := p.semanticSum
	latencyNs := p.shadowLatencyNs
	p.statsMu.Unlock()

	var schemaRate, semanticAvg, avgLatencyMs float64
	if completed > 0 {
		schemaRate = math.Round((float64(schemaMatches)/float64(completed))*10000) / 10000
		semanticAvg = math.Round((semanticSum/float64(completed))*10000) / 10000
		avgLatencyMs = math.Round((float64(latencyNs)/float64(completed)/1e6)*1000) / 1000
	}

	return PoolMetrics{
		Enabled:              p.enabled,
		TargetURL:            p.cfg.TargetURL,
		SampleRate:           p.cfg.SampleRate,
		Workers:              p.cfg.Workers,
		QueueSize:            p.cfg.QueueSize,
		QueueDepth:           qDepth,
		Submitted:            p.submitted.Load(),
		Sampled:              p.sampled.Load(),
		Enqueued:             p.enqueued.Load(),
		Dropped:              p.dropped.Load(),
		Completed:            completed,
		Errors:               errs,
		StatusMatches:        statusMatches,
		SchemaMatches:        schemaMatches,
		SchemaMismatches:     schemaMismatch,
		AgreedCount:          agreed,
		SchemaAgreementRate:  schemaRate,
		SemanticAgreementAvg: semanticAvg,
		AvgShadowLatencyMs:   avgLatencyMs,
	}
}

// CompareResponses validates HTTP status, recursive JSON schema equivalence, and
// token-level semantic similarity between primary and shadow responses.
func CompareResponses(primaryStatus int, primaryBody []byte, shadowStatus int, shadowBody []byte, threshold float64) AgreementResult {
	if threshold <= 0 {
		threshold = 0.5
	}
	res := AgreementResult{
		StatusMatch: primaryStatus == shadowStatus,
	}

	var pVal, sVal any
	pErr := json.Unmarshal(primaryBody, &pVal)
	sErr := json.Unmarshal(shadowBody, &sVal)

	if pErr == nil && sErr == nil {
		res.JSONValid = true
		res.SchemaMatch = jsonSchemaMatches(pVal, sVal)
		pText := extractSemanticText(pVal, string(primaryBody))
		sText := extractSemanticText(sVal, string(shadowBody))
		res.SemanticScore = jaccardSimilarity(pText, sText)
	} else {
		res.JSONValid = false
		res.SchemaMatch = false
		res.SemanticScore = jaccardSimilarity(string(primaryBody), string(shadowBody))
	}

	res.SemanticScore = math.Round(res.SemanticScore*10000) / 10000
	res.Agreed = res.StatusMatch && res.SchemaMatch && res.SemanticScore >= threshold
	return res
}

// jsonSchemaMatches checks recursive structural compatibility: same JSON value kinds,
// matching object keys, and compatible array element shapes.
func jsonSchemaMatches(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}

	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, aval := range av {
			bval, exists := bv[k]
			if !exists {
				return false
			}
			if !jsonSchemaMatches(aval, bval) {
				return false
			}
		}
		return true
	case []any:
		bv, ok := b.([]any)
		if !ok {
			return false
		}
		if len(av) == 0 && len(bv) == 0 {
			return true
		}
		if len(av) == 0 || len(bv) == 0 {
			return false
		}
		// Compare representative first element schema (standard for OpenAI choices/data arrays).
		return jsonSchemaMatches(av[0], bv[0])
	case string:
		_, ok := b.(string)
		return ok
	case float64:
		_, ok := b.(float64)
		return ok
	case bool:
		_, ok := b.(bool)
		return ok
	default:
		return false
	}
}

// extractSemanticText extracts the assistant completion text from OpenAI chat.completion
// payloads when present, falling back to the raw string representation.
func extractSemanticText(v any, fallback string) string {
	obj, ok := v.(map[string]any)
	if !ok {
		return fallback
	}
	choices, ok := obj["choices"].([]any)
	if !ok || len(choices) == 0 {
		return fallback
	}
	first, ok := choices[0].(map[string]any)
	if !ok {
		return fallback
	}
	if msg, ok := first["message"].(map[string]any); ok {
		if content, ok := msg["content"].(string); ok {
			return content
		}
	}
	if txt, ok := first["text"].(string); ok {
		return txt
	}
	return fallback
}

func jaccardSimilarity(a, b string) float64 {
	ta := tokenize(a)
	tb := tokenize(b)
	if len(ta) == 0 && len(tb) == 0 {
		return 1.0
	}
	if len(ta) == 0 || len(tb) == 0 {
		return 0.0
	}
	inter := 0
	for tok := range ta {
		if _, ok := tb[tok]; ok {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	if union == 0 {
		return 1.0
	}
	return float64(inter) / float64(union)
}

func tokenize(s string) map[string]struct{} {
	out := make(map[string]struct{})
	var buf strings.Builder
	flush := func() {
		if buf.Len() > 0 {
			out[buf.String()] = struct{}{}
			buf.Reset()
		}
	}
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			buf.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection",
		"keep-alive",
		"proxy-authenticate",
		"proxy-authorization",
		"te",
		"trailers",
		"transfer-encoding",
		"upgrade",
		"content-length",
		"host":
		return true
	default:
		return false
	}
}
