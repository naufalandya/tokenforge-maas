package proxy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/naufalandya/tokenforge-gateway/internal/limiter"
	"github.com/naufalandya/tokenforge-gateway/internal/proxy"
)

func TestEdgeProxyChatCompletionsModelsAndMetrics(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"qwen2.5-7b-id","object":"model"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-TokenForge-Trace-ID", "trc-test-001")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Sovereign reply"},"finish_reason":"stop"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	edge, err := proxy.NewEdgeProxy(proxy.EdgeConfig{
		UpstreamURL: upstream.URL,
		Version:     "1.0.0-test",
	})
	if err != nil {
		t.Fatalf("NewEdgeProxy failed: %v", err)
	}
	defer edge.Close(context.Background())

	// 1. GET /edge/health
	rec := httptest.NewRecorder()
	edge.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/edge/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /edge/health, got %d", rec.Code)
	}

	// 2. GET /v1/models
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer tf-fsi-key")
	req.Header.Set("X-Enforcement-Profile", "regulated-fsi")
	edge.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /v1/models, got %d", rec.Code)
	}
	if rec.Header().Get("X-TokenForge-Edge-Priority") != "CRITICAL" {
		t.Fatalf("expected CRITICAL priority header, got %q", rec.Header().Get("X-TokenForge-Edge-Priority"))
	}

	// 3. POST /v1/chat/completions
	rec = httptest.NewRecorder()
	chatReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"qwen2.5-7b-id","messages":[{"role":"user","content":"halo"}]}`))
	chatReq.Header.Set("Content-Type", "application/json")
	chatReq.Header.Set("X-Enforcement-Profile", "gov-sovereign")
	edge.ServeHTTP(rec, chatReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /v1/chat/completions, got %d", rec.Code)
	}
	if rec.Header().Get("X-TokenForge-Trace-ID") != "trc-test-001" {
		t.Fatalf("expected upstream trace header to pass through")
	}

	// 4. GET /edge/metrics
	rec = httptest.NewRecorder()
	edge.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/edge/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /edge/metrics, got %d", rec.Code)
	}
	var metrics map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &metrics); err != nil {
		t.Fatalf("invalid /edge/metrics JSON: %v", err)
	}
	if metrics["requests_proxied"].(float64) != 2 {
		t.Fatalf("expected requests_proxied=2, got %v", metrics["requests_proxied"])
	}
	if _, ok := metrics["gradient2"]; !ok {
		t.Fatalf("missing gradient2 section in /edge/metrics")
	}
	if _, ok := metrics["codel"]; !ok {
		t.Fatalf("missing codel section in /edge/metrics")
	}
	if _, ok := metrics["shadow"]; !ok {
		t.Fatalf("missing shadow section in /edge/metrics")
	}
}

func TestEdgeProxyZeroBlockingShadowReplay400ms(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-p","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Sovereign banking compliance verified"},"finish_reason":"stop"}]}`))
	}))
	defer primary.Close()

	var shadowHits atomic.Int32
	slowShadow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		shadowHits.Add(1)
		time.Sleep(400 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-s","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Sovereign banking compliance verified ok"},"finish_reason":"stop"}]}`))
	}))
	defer slowShadow.Close()

	edge, err := proxy.NewEdgeProxy(proxy.EdgeConfig{
		UpstreamURL:       primary.URL,
		ShadowUpstreamURL: slowShadow.URL,
		ShadowRate:        1.0,
		ShadowWorkers:     2,
		ShadowQueueSize:   16,
		ShadowTimeout:     2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewEdgeProxy failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		edge.Close(ctx)
	}()

	start := time.Now()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"qwen2.5-7b-id","messages":[{"role":"user","content":"cek kepatuhan"}]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", "bank-mandiri-fsi")
	edge.ServeHTTP(rec, req)
	callerLatency := time.Since(start)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from primary, got %d", rec.Code)
	}
	if rec.Header().Get("X-TokenForge-Edge-Shadow") != "enqueued" {
		t.Fatalf("expected X-TokenForge-Edge-Shadow=enqueued, got %q", rec.Header().Get("X-TokenForge-Edge-Shadow"))
	}
	if callerLatency > 100*time.Millisecond {
		t.Fatalf("caller latency %v was blocked by 400ms shadow upstream", callerLatency)
	}

	// Wait for async shadow worker to finish and assert /edge/metrics reflects agreement.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if edge.ShadowPool().Metrics().Completed >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if shadowHits.Load() != 1 {
		t.Fatalf("expected 1 shadow replay hit, got %d", shadowHits.Load())
	}

	mRec := httptest.NewRecorder()
	edge.ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/edge/metrics", nil))
	var payload struct {
		Shadow struct {
			Completed            uint64  `json:"completed"`
			SchemaAgreementRate  float64 `json:"schema_agreement_rate"`
			SemanticAgreementAvg float64 `json:"semantic_agreement_avg"`
			AvgShadowLatencyMs   float64 `json:"avg_shadow_latency_ms"`
		} `json:"shadow"`
	}
	if err := json.Unmarshal(mRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed decoding metrics: %v", err)
	}
	if payload.Shadow.Completed != 1 || payload.Shadow.SchemaAgreementRate != 1.0 {
		t.Fatalf("unexpected shadow metrics: %+v", payload.Shadow)
	}
	if payload.Shadow.AvgShadowLatencyMs < 350 {
		t.Fatalf("expected avg shadow latency >= 350ms, got %v", payload.Shadow.AvgShadowLatencyMs)
	}
}

func TestEdgeProxyCoDelProtectsCriticalUnderOverload(t *testing.T) {
	releaseBlock := make(chan struct{})
	inFlightReached := make(chan struct{}, 2)

	slowUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hold") == "true" {
			inFlightReached <- struct{}{}
			<-releaseBlock
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-ok","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	defer slowUpstream.Close()

	edge, err := proxy.NewEdgeProxy(proxy.EdgeConfig{
		UpstreamURL: slowUpstream.URL,
		LimiterConfig: limiter.Gradient2Config{
			InitialLimit: 2,
			MinLimit:     2,
			MaxLimit:     8,
		},
		CoDelConfig: limiter.CoDelConfig{
			TargetDelay:          25 * time.Millisecond,
			Interval:             40 * time.Millisecond,
			MaxQueueDepth:        8,
			CriticalReserveSlots: 2,
		},
	})
	if err != nil {
		t.Fatalf("NewEdgeProxy failed: %v", err)
	}
	defer edge.Close(context.Background())

	edgeSrv := httptest.NewServer(edge)
	defer edgeSrv.Close()

	// Occupy both normal concurrency slots with in-flight NORMAL requests.
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, edgeSrv.URL+"/v1/chat/completions", bytes.NewBufferString(`{"model":"qwen","messages":[{"role":"user","content":"hold"}]}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Hold", "true")
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
		}()
	}

	// Wait until both slots are actively occupied at upstream.
	for range 2 {
		select {
		case <-inFlightReached:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for upstream saturation")
		}
	}

	// 1. BEST_EFFORT (growth-builder) requests MUST be shed with HTTP 503.
	var bestEffortShed int
	for range 5 {
		req, _ := http.NewRequest(http.MethodPost, edgeSrv.URL+"/v1/chat/completions", bytes.NewBufferString(`{"model":"qwen","messages":[{"role":"user","content":"spam"}]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Enforcement-Profile", "growth-builder")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("best-effort request failed: %v", err)
		}
		if resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get("X-TokenForge-Edge-Shed") == "true" {
			bestEffortShed++
		}
		_ = resp.Body.Close()
	}
	if bestEffortShed != 5 {
		t.Fatalf("expected all 5 BEST_EFFORT requests shed with 503 under saturation, got %d", bestEffortShed)
	}

	// 2. CRITICAL (regulated-fsi & gov-sovereign) requests MUST succeed with HTTP 200!
	for _, profile := range []string{"regulated-fsi", "gov-sovereign"} {
		req, _ := http.NewRequest(http.MethodPost, edgeSrv.URL+"/v1/chat/completions", bytes.NewBufferString(`{"model":"qwen","messages":[{"role":"user","content":"critical"}]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Enforcement-Profile", profile)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("CRITICAL (%s) request errored: %v", profile, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CRITICAL (%s) must survive saturation, got status %d", profile, resp.StatusCode)
		}
		if resp.Header.Get("X-TokenForge-Edge-Priority") != "CRITICAL" {
			t.Fatalf("expected CRITICAL header for %s, got %q", profile, resp.Header.Get("X-TokenForge-Edge-Priority"))
		}
		_ = resp.Body.Close()
	}

	close(releaseBlock)
	wg.Wait()

	// Verify /edge/metrics recorded both sheds and CRITICAL admissions.
	resp, err := http.Get(edgeSrv.URL + "/edge/metrics")
	if err != nil {
		t.Fatalf("GET /edge/metrics failed: %v", err)
	}
	defer resp.Body.Close()
	var m struct {
		RequestsShed uint64 `json:"requests_shed"`
		CoDel        struct {
			ByPriority map[string]struct {
				Admitted uint64 `json:"admitted"`
				Shed     uint64 `json:"shed"`
			} `json:"by_priority"`
		} `json:"codel"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("decode /edge/metrics failed: %v", err)
	}
	if m.RequestsShed != 5 {
		t.Fatalf("expected requests_shed=5, got %d", m.RequestsShed)
	}
	if m.CoDel.ByPriority["CRITICAL"].Admitted != 2 || m.CoDel.ByPriority["CRITICAL"].Shed != 0 {
		t.Fatalf("expected CRITICAL admitted=2 shed=0, got %+v", m.CoDel.ByPriority["CRITICAL"])
	}
	if m.CoDel.ByPriority["BEST_EFFORT"].Shed != 5 {
		t.Fatalf("expected BEST_EFFORT shed=5, got %+v", m.CoDel.ByPriority["BEST_EFFORT"])
	}
}
