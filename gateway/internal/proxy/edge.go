package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/naufalandya/tokenforge-gateway/internal/limiter"
	"github.com/naufalandya/tokenforge-gateway/internal/shadow"
)

// EdgeConfig configures the TokenForge Go Edge Data Plane proxy.
type EdgeConfig struct {
	UpstreamURL       string
	ShadowUpstreamURL string
	ShadowRate        float64
	ShadowWorkers     int
	ShadowQueueSize   int
	ShadowTimeout     time.Duration
	LimiterConfig     limiter.Gradient2Config
	CoDelConfig       limiter.CoDelConfig
	UpstreamTimeout   time.Duration
	MaxBodyBytes      int64
	Version           string
	HTTPClient        *http.Client
	ShadowHTTPClient  *http.Client
}

func (c EdgeConfig) withDefaults() EdgeConfig {
	if strings.TrimSpace(c.UpstreamURL) == "" {
		c.UpstreamURL = "http://127.0.0.1:8080"
	}
	c.UpstreamURL = strings.TrimRight(strings.TrimSpace(c.UpstreamURL), "/")
	if c.UpstreamTimeout <= 0 {
		c.UpstreamTimeout = 60 * time.Second
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = 10 << 20 // 10 MiB
	}
	if c.Version == "" {
		c.Version = "dev"
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{
			Timeout: c.UpstreamTimeout,
			Transport: &http.Transport{
				MaxIdleConns:        256,
				MaxIdleConnsPerHost: 128,
				IdleConnTimeout:     90 * time.Second,
			},
		}
	}
	return c
}

// EdgeProxy is the OpenAI-compatible sovereign edge reverse proxy enforcing
// Gradient2 adaptive concurrency, priority-aware CoDel load shedding, and
// non-blocking async shadow replay.
type EdgeProxy struct {
	cfg       EdgeConfig
	upstream  *url.URL
	startedAt time.Time
	grad      *limiter.Gradient2Limiter
	shedder   *limiter.CoDelShedder
	shadow    *shadow.Pool
	mux       *http.ServeMux

	requestsTotal   atomic.Uint64
	requestsProxied atomic.Uint64
	requestsShed    atomic.Uint64
	upstreamErrors  atomic.Uint64
}

// NewEdgeProxy initializes the edge proxy and its adaptive limiter, CoDel shedder,
// and optional shadow replay worker pool.
func NewEdgeProxy(cfg EdgeConfig) (*EdgeProxy, error) {
	resolved := cfg.withDefaults()
	parsed, err := url.Parse(resolved.UpstreamURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q", resolved.UpstreamURL)
	}

	grad := limiter.NewGradient2(resolved.LimiterConfig)
	shedder := limiter.NewCoDelShedder(resolved.CoDelConfig, grad)
	shadowPool := shadow.NewPool(shadow.PoolConfig{
		TargetURL:      resolved.ShadowUpstreamURL,
		SampleRate:     resolved.ShadowRate,
		Workers:        resolved.ShadowWorkers,
		QueueSize:      resolved.ShadowQueueSize,
		RequestTimeout: resolved.ShadowTimeout,
		HTTPClient:     resolved.ShadowHTTPClient,
	})

	p := &EdgeProxy{
		cfg:       resolved,
		upstream:  parsed,
		startedAt: time.Now(),
		grad:      grad,
		shedder:   shedder,
		shadow:    shadowPool,
		mux:       http.NewServeMux(),
	}

	p.mux.HandleFunc("GET /edge/health", p.handleHealth)
	p.mux.HandleFunc("GET /edge/metrics", p.handleMetrics)
	p.mux.HandleFunc("POST /v1/chat/completions", p.handleProxy)
	p.mux.HandleFunc("GET /v1/models", p.handleProxy)
	p.mux.HandleFunc("POST /v1/embeddings", p.handleProxy)

	return p, nil
}

// ServeHTTP dispatches incoming HTTP requests to edge control or OpenAI data-plane routes.
func (p *EdgeProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mux.ServeHTTP(w, r)
}

// Close gracefully stops background shadow workers.
func (p *EdgeProxy) Close(ctx context.Context) {
	p.shadow.Close(ctx)
}

// Limiter returns the underlying Gradient2 adaptive concurrency limiter.
func (p *EdgeProxy) Limiter() *limiter.Gradient2Limiter {
	return p.grad
}

// Shedder returns the underlying priority-aware CoDel load shedder.
func (p *EdgeProxy) Shedder() *limiter.CoDelShedder {
	return p.shedder
}

// ShadowPool returns the underlying non-blocking shadow replay worker pool.
func (p *EdgeProxy) ShadowPool() *shadow.Pool {
	return p.shadow
}

func (p *EdgeProxy) handleHealth(w http.ResponseWriter, _ *http.Request) {
	gSnap := p.grad.Snapshot()
	cSnap := p.shedder.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "ok",
		"service":           "tokenforge-gateway",
		"version":           p.cfg.Version,
		"upstream":          p.cfg.UpstreamURL,
		"shadow_enabled":    p.shadow.Enabled(),
		"concurrency_limit": gSnap.Limit,
		"inflight":          gSnap.Inflight,
		"codel_dropping":    cSnap.Dropping,
		"uptime_sec":        int64(time.Since(p.startedAt).Seconds()),
	})
}

func (p *EdgeProxy) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"service":          "tokenforge-gateway",
		"version":          p.cfg.Version,
		"uptime_sec":       int64(time.Since(p.startedAt).Seconds()),
		"requests_total":   p.requestsTotal.Load(),
		"requests_proxied": p.requestsProxied.Load(),
		"requests_shed":    p.requestsShed.Load(),
		"upstream_errors":  p.upstreamErrors.Load(),
		"gradient2":        p.grad.Snapshot(),
		"codel":            p.shedder.Snapshot(),
		"shadow":           p.shadow.Metrics(),
	})
}

func (p *EdgeProxy) handleProxy(w http.ResponseWriter, r *http.Request) {
	p.requestsTotal.Add(1)

	priority := extractPriority(r.Header)
	done, err := p.shedder.Admit(r.Context(), priority)
	if err != nil {
		if errors.Is(err, limiter.ErrLoadShed) {
			p.requestsShed.Add(1)
			w.Header().Set("Retry-After", "1")
			w.Header().Set("X-TokenForge-Edge-Shed", "true")
			w.Header().Set("X-TokenForge-Edge-Priority", priority.String())
			w.Header().Set("X-TokenForge-Edge-Limit", strconv.Itoa(p.grad.Limit()))
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error": map[string]any{
					"type":     "overloaded_error",
					"code":     "load_shed",
					"message":  fmt.Sprintf("TokenForge edge shed %s request due to upstream saturation.", priority.String()),
					"priority": priority.String(),
				},
			})
			return
		}
		writeJSON(w, http.StatusGatewayTimeout, map[string]any{
			"error": map[string]any{
				"type":    "timeout_error",
				"code":    "request_cancelled",
				"message": err.Error(),
			},
		})
		return
	}

	// Read request body once (bounded) so we can forward cleanly and replay asynchronously.
	var reqBody []byte
	if r.Body != nil {
		var readErr error
		reqBody, readErr = io.ReadAll(io.LimitReader(r.Body, p.cfg.MaxBodyBytes+1))
		if readErr != nil {
			done(false)
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": map[string]any{
					"type":    "invalid_request_error",
					"code":    "body_read_failed",
					"message": "Failed to read request body.",
				},
			})
			return
		}
		if int64(len(reqBody)) > p.cfg.MaxBodyBytes {
			done(false)
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
				"error": map[string]any{
					"type":    "invalid_request_error",
					"code":    "payload_too_large",
					"message": "Request body exceeds edge gateway limit.",
				},
			})
			return
		}
	}

	targetURL := p.cfg.UpstreamURL + r.URL.Path
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bytes.NewReader(reqBody))
	if err != nil {
		done(true)
		p.upstreamErrors.Add(1)
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": map[string]any{
				"type":    "upstream_error",
				"code":    "request_build_failed",
				"message": err.Error(),
			},
		})
		return
	}

	copyHeaders(upReq.Header, r.Header)
	upReq.Header.Set("X-TokenForge-Edge-Priority", priority.String())

	start := time.Now()
	upResp, err := p.cfg.HTTPClient.Do(upReq)
	upstreamLatency := time.Since(start)
	if err != nil {
		done(true)
		p.upstreamErrors.Add(1)
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": map[string]any{
				"type":    "upstream_error",
				"code":    "upstream_unreachable",
				"message": "TokenForge security engine upstream unreachable.",
			},
		})
		return
	}
	defer upResp.Body.Close()

	respBody, readErr := io.ReadAll(io.LimitReader(upResp.Body, p.cfg.MaxBodyBytes))
	if readErr != nil {
		done(true)
		p.upstreamErrors.Add(1)
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": map[string]any{
				"type":    "upstream_error",
				"code":    "upstream_read_failed",
				"message": "Failed to read upstream response.",
			},
		})
		return
	}

	isUpstreamError := upResp.StatusCode >= 500
	done(isUpstreamError)
	p.requestsProxied.Add(1)
	if isUpstreamError {
		p.upstreamErrors.Add(1)
	}

	// Non-blocking shadow submission (never delays caller response).
	shadowStatus := shadow.SubmitSkipped
	if p.shadow.Enabled() && r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions" {
		shadowStatus = p.shadow.Submit(shadow.Job{
			Method:         r.Method,
			Path:           r.URL.Path,
			RawQuery:       r.URL.RawQuery,
			Headers:        r.Header.Clone(),
			RequestBody:    reqBody,
			PrimaryStatus:  upResp.StatusCode,
			PrimaryBody:    respBody,
			PrimaryLatency: upstreamLatency,
			TenantID:       r.Header.Get("X-Tenant-ID"),
			Model:          extractModelField(reqBody),
		})
	}

	copyHeaders(w.Header(), upResp.Header)
	w.Header().Set("X-TokenForge-Edge-Priority", priority.String())
	w.Header().Set("X-TokenForge-Edge-Limit", strconv.Itoa(p.grad.Limit()))
	w.Header().Set("X-TokenForge-Edge-Latency-Ms", fmt.Sprintf("%.3f", float64(upstreamLatency.Microseconds())/1000.0))
	w.Header().Set("X-TokenForge-Edge-Shadow", string(shadowStatus))
	w.Header().Del("Content-Length")

	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(respBody)
}

func extractPriority(h http.Header) limiter.Priority {
	explicit := h.Get("X-Priority")
	profile := h.Get("X-Enforcement-Profile")
	if profile == "" {
		profile = h.Get("X-TokenForge-Profile")
	}
	tenant := h.Get("X-Tenant-ID")
	return limiter.PriorityFromMetadata(explicit, profile, tenant)
}

func extractModelField(body []byte) string {
	var payload struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(body, &payload); err == nil {
		return payload.Model
	}
	return ""
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isHopByHop(k string) bool {
	switch strings.ToLower(k) {
	case "connection",
		"keep-alive",
		"proxy-authenticate",
		"proxy-authorization",
		"te",
		"trailers",
		"transfer-encoding",
		"upgrade",
		"host":
		return true
	default:
		return false
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
