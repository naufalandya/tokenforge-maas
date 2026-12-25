package limiter

import (
	"math"
	"sync"
	"time"
)

// Gradient2Config tunes the Netflix Gradient2 adaptive concurrency limiter.
// All fields have safe production defaults when left at their zero value.
type Gradient2Config struct {
	InitialLimit int
	MinLimit     int
	MaxLimit     int
	Smoothing    float64
	LongWindow   int
	RttTolerance float64
	// QueueSize overrides the Little's Law headroom added when healthy.
	// If <= 0, sqrt(limit) is used dynamically.
	QueueSize float64
}

func (c Gradient2Config) withDefaults() Gradient2Config {
	if c.InitialLimit <= 0 {
		c.InitialLimit = 24
	}
	if c.MinLimit <= 0 {
		c.MinLimit = 4
	}
	if c.MaxLimit <= 0 {
		c.MaxLimit = 256
	}
	if c.MaxLimit < c.MinLimit {
		c.MaxLimit = c.MinLimit
	}
	if c.InitialLimit < c.MinLimit {
		c.InitialLimit = c.MinLimit
	}
	if c.InitialLimit > c.MaxLimit {
		c.InitialLimit = c.MaxLimit
	}
	if c.Smoothing <= 0 || c.Smoothing > 1 {
		c.Smoothing = 0.2
	}
	if c.LongWindow <= 0 {
		c.LongWindow = 600
	}
	if c.RttTolerance <= 0 {
		c.RttTolerance = 1.2
	}
	return c
}

// Gradient2Snapshot is a point-in-time telemetry view of the adaptive limiter.
type Gradient2Snapshot struct {
	Limit          int     `json:"limit"`
	EstimatedLimit float64 `json:"estimated_limit"`
	Inflight       int     `json:"inflight"`
	ShortRTTMs     float64 `json:"short_rtt_ms"`
	LongRTTMs      float64 `json:"long_rtt_ms"`
	LastGradient   float64 `json:"last_gradient"`
	Samples        uint64  `json:"samples"`
	Acquired       uint64  `json:"acquired"`
	Rejected       uint64  `json:"rejected"`
}

// Gradient2Limiter implements Netflix's Gradient2 adaptive concurrency control.
//
// It tracks a fast-moving shortRTT EWMA against a slow baseline longRTT EWMA:
//
//	gradient = clamp((longRTT * rttTolerance) / shortRTT, 0.5, 1.0)
//
// Under healthy conditions (gradient == 1.0), concurrency grows via Little's Law
// headroom (queueSize = sqrt(limit)) when utilization is active. When queueing
// causes shortRTT to spike above longRTT (gradient < 1.0) or upstream errors occur,
// concurrency smoothly contracts toward MinLimit.
type Gradient2Limiter struct {
	mu sync.Mutex

	cfg            Gradient2Config
	estimatedLimit float64
	inflight       int
	shortRTT       float64 // nanoseconds
	longRTT        float64 // nanoseconds
	lastGradient   float64
	samples        uint64
	acquired       uint64
	rejected       uint64
}

// NewGradient2 creates a new Gradient2 adaptive concurrency limiter.
func NewGradient2(cfg Gradient2Config) *Gradient2Limiter {
	resolved := cfg.withDefaults()
	return &Gradient2Limiter{
		cfg:            resolved,
		estimatedLimit: float64(resolved.InitialLimit),
		lastGradient:   1.0,
	}
}

// TryAcquire attempts to reserve a normal concurrency slot.
// When ok is true, the caller MUST invoke the returned release callback once
// the downstream call finishes.
func (g *Gradient2Limiter) TryAcquire() (release func(rtt time.Duration, dropped bool), ok bool) {
	return g.TryAcquireWithHeadroom(0)
}

// TryAcquireWithHeadroom attempts to reserve a concurrency slot allowing up to
// extraHeadroom above the adaptive limit (used to protect CRITICAL traffic).
func (g *Gradient2Limiter) TryAcquireWithHeadroom(extraHeadroom int) (release func(rtt time.Duration, dropped bool), ok bool) {
	g.mu.Lock()
	limit := g.currentLimitLocked()
	capLimit := limit + max(0, extraHeadroom)
	if g.inflight >= capLimit {
		g.rejected++
		g.mu.Unlock()
		return nil, false
	}
	g.inflight++
	inflightAtStart := g.inflight
	g.acquired++
	g.mu.Unlock()

	var once sync.Once
	return func(rtt time.Duration, dropped bool) {
		once.Do(func() {
			g.releaseAndSample(rtt, inflightAtStart, dropped)
		})
	}, true
}

func (g *Gradient2Limiter) releaseAndSample(rtt time.Duration, inflightAtStart int, dropped bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inflight > 0 {
		g.inflight--
	}
	g.onSampleLocked(rtt, inflightAtStart, dropped)
}

// OnSample updates the adaptive limit directly with an observed RTT sample.
// It returns the updated integer concurrency limit.
func (g *Gradient2Limiter) OnSample(rtt time.Duration, inflight int, dropped bool) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.onSampleLocked(rtt, inflight, dropped)
}

func (g *Gradient2Limiter) onSampleLocked(rtt time.Duration, inflight int, dropped bool) int {
	if dropped {
		g.samples++
		g.lastGradient = 0.5
		shrunk := g.estimatedLimit * (1.0 - g.cfg.Smoothing*0.5)
		if shrunk > g.estimatedLimit*0.85 {
			shrunk = g.estimatedLimit * 0.85
		}
		g.estimatedLimit = clampFloat(shrunk, float64(g.cfg.MinLimit), float64(g.cfg.MaxLimit))
		return g.currentLimitLocked()
	}

	if rtt <= 0 {
		return g.currentLimitLocked()
	}

	sampleNs := float64(rtt.Nanoseconds())
	g.samples++

	if g.samples == 1 {
		g.shortRTT = sampleNs
		g.longRTT = sampleNs
		g.lastGradient = 1.0
		return g.currentLimitLocked()
	}

	// Fast EWMA for short-term RTT.
	g.shortRTT = g.shortRTT*(1.0-g.cfg.Smoothing) + sampleNs*g.cfg.Smoothing

	// Slow EWMA for baseline long-term RTT (bounded window warmup).
	window := float64(g.cfg.LongWindow)
	if float64(g.samples) < window {
		window = float64(g.samples)
	}
	longAlpha := 1.0 / window
	g.longRTT = g.longRTT*(1.0-longAlpha) + sampleNs*longAlpha

	// Drift downward if longRTT drifts far above current shortRTT (e.g. backend sped up).
	if g.longRTT > g.shortRTT*2.0 {
		g.longRTT = g.longRTT * 0.95
	}

	rawGradient := (g.longRTT * g.cfg.RttTolerance) / g.shortRTT
	gradient := clampFloat(rawGradient, 0.5, 1.0)
	g.lastGradient = gradient

	queueSize := g.cfg.QueueSize
	if queueSize <= 0 {
		queueSize = math.Max(1.0, math.Sqrt(g.estimatedLimit))
	}

	var targetLimit float64
	if gradient < 1.0 {
		// Queueing detected: shrink limit proportionally without adding growth headroom
		// when congestion is sustained.
		targetLimit = g.estimatedLimit * gradient
	} else {
		// Healthy latency: grow via Little's Law headroom if not app-limited.
		appLimitedThreshold := int(math.Floor(g.estimatedLimit * 0.5))
		if inflight >= appLimitedThreshold {
			targetLimit = g.estimatedLimit + queueSize
		} else {
			targetLimit = g.estimatedLimit
		}
	}

	newLimit := g.estimatedLimit*(1.0-g.cfg.Smoothing) + targetLimit*g.cfg.Smoothing
	g.estimatedLimit = clampFloat(newLimit, float64(g.cfg.MinLimit), float64(g.cfg.MaxLimit))
	return g.currentLimitLocked()
}

// Limit returns the current integer concurrency limit.
func (g *Gradient2Limiter) Limit() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.currentLimitLocked()
}

func (g *Gradient2Limiter) currentLimitLocked() int {
	lim := int(math.Round(g.estimatedLimit))
	if lim < g.cfg.MinLimit {
		return g.cfg.MinLimit
	}
	if lim > g.cfg.MaxLimit {
		return g.cfg.MaxLimit
	}
	return lim
}

// Inflight returns the current number of active in-flight requests.
func (g *Gradient2Limiter) Inflight() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.inflight
}

// Snapshot returns a thread-safe telemetry copy of the limiter's state.
func (g *Gradient2Limiter) Snapshot() Gradient2Snapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	return Gradient2Snapshot{
		Limit:          g.currentLimitLocked(),
		EstimatedLimit: math.Round(g.estimatedLimit*100) / 100,
		Inflight:       g.inflight,
		ShortRTTMs:     math.Round((g.shortRTT/1e6)*1000) / 1000,
		LongRTTMs:      math.Round((g.longRTT/1e6)*1000) / 1000,
		LastGradient:   math.Round(g.lastGradient*10000) / 10000,
		Samples:        g.samples,
		Acquired:       g.acquired,
		Rejected:       g.rejected,
	}
}

func clampFloat(v, minV, maxV float64) float64 {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}
