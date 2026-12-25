package shadow_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/naufalandya/tokenforge-gateway/internal/shadow"
)

func TestShadowPoolZeroBlockingAgainstSlowUpstream(t *testing.T) {
	var received atomic.Int32
	slowShadow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		if r.Header.Get("X-TokenForge-Shadow-Replay") != "true" {
			t.Errorf("missing X-TokenForge-Shadow-Replay header")
		}
		time.Sleep(400 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"chatcmpl-shadow","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Jakarta sovereign cloud response verified"},"finish_reason":"stop"}]}`))
	}))
	defer slowShadow.Close()

	pool := shadow.NewPool(shadow.PoolConfig{
		TargetURL:      slowShadow.URL,
		SampleRate:     1.0,
		Workers:        2,
		QueueSize:      4,
		RequestTimeout: 2 * time.Second,
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		pool.Close(ctx)
	}()

	primaryBody := []byte(`{"id":"chatcmpl-primary","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Jakarta sovereign cloud response ok"},"finish_reason":"stop"}]}`)

	// Submit 20 jobs instantaneously against a 400ms shadow server with queue size 4.
	// Submit MUST never block; overflow jobs MUST be dropped cleanly.
	start := time.Now()
	var enqueued, dropped int
	for range 20 {
		st := pool.Submit(shadow.Job{
			Method:        http.MethodPost,
			Path:          "/v1/chat/completions",
			Headers:       http.Header{"Content-Type": []string{"application/json"}},
			RequestBody:   []byte(`{"model":"qwen2.5:7b","messages":[{"role":"user","content":"hello"}]}`),
			PrimaryStatus: http.StatusOK,
			PrimaryBody:   primaryBody,
		})
		switch st {
		case shadow.SubmitEnqueued:
			enqueued++
		case shadow.SubmitDropped:
			dropped++
		}
	}
	submitElapsed := time.Since(start)

	if submitElapsed > 50*time.Millisecond {
		t.Fatalf("shadow Submit blocked caller for %v (expected < 50ms against 400ms upstream)", submitElapsed)
	}
	if dropped == 0 {
		t.Fatalf("expected queue overflow jobs to drop cleanly, got enqueued=%d dropped=%d", enqueued, dropped)
	}
	if enqueued == 0 {
		t.Fatalf("expected some jobs to enqueue, got 0")
	}

	// Wait for at least 2 slow shadow calls to finish and verify agreement tracking.
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if pool.Metrics().Completed >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	m := pool.Metrics()
	if m.Completed < 2 {
		t.Fatalf("expected >= 2 completed shadow replays, got %+v", m)
	}
	if m.Dropped == 0 {
		t.Fatalf("expected dropped counter > 0, got %+v", m)
	}
	if m.SchemaAgreementRate != 1.0 {
		t.Fatalf("expected schema_agreement_rate=1.0, got %v", m.SchemaAgreementRate)
	}
	if m.SemanticAgreementAvg < 0.6 {
		t.Fatalf("expected high semantic agreement, got %v", m.SemanticAgreementAvg)
	}
	if m.AvgShadowLatencyMs < 350 {
		t.Fatalf("expected avg shadow latency >= 350ms, got %v", m.AvgShadowLatencyMs)
	}
}

func TestCompareResponsesSchemaAndSemanticAgreement(t *testing.T) {
	primary := []byte(`{"id":"1","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"Pembayaran QRIS berhasil diverifikasi"},"finish_reason":"stop"}],"usage":{"total_tokens":42}}`)
	shadowMatch := []byte(`{"id":"2","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"Pembayaran QRIS berhasil diproses"},"finish_reason":"stop"}],"usage":{"total_tokens":39}}`)
	shadowSchemaDrift := []byte(`{"id":"2","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"Pembayaran QRIS berhasil"}}],"extra_field":true}`)

	okRes := shadow.CompareResponses(200, primary, 200, shadowMatch, 0.5)
	if !okRes.StatusMatch || !okRes.JSONValid || !okRes.SchemaMatch || !okRes.Agreed {
		t.Fatalf("expected full agreement for compatible responses, got %+v", okRes)
	}
	if okRes.SemanticScore < 0.5 {
		t.Fatalf("expected semantic score >= 0.5, got %v", okRes.SemanticScore)
	}

	driftRes := shadow.CompareResponses(200, primary, 200, shadowSchemaDrift, 0.5)
	if driftRes.SchemaMatch || driftRes.Agreed {
		t.Fatalf("expected schema drift to fail agreement, got %+v", driftRes)
	}

	statusMismatch := shadow.CompareResponses(200, primary, 503, shadowMatch, 0.5)
	if statusMismatch.StatusMatch || statusMismatch.Agreed {
		t.Fatalf("expected status mismatch to fail agreement, got %+v", statusMismatch)
	}
}
