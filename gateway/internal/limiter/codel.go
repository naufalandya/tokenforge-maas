package limiter

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"time"
)

// ErrLoadShed indicates the request was proactively shed by CoDel overload protection.
var ErrLoadShed = errors.New("load shed: upstream saturated")

// Priority represents request criticality for TokenForge tenant tiers.
type Priority int

const (
	// PriorityBestEffort is shed first under saturation (e.g. growth-builder).
	PriorityBestEffort Priority = iota
	// PriorityNormal is standard enterprise traffic.
	PriorityNormal
	// PriorityCritical is protected sovereign traffic (regulated-fsi, gov-sovereign).
	PriorityCritical
)

// String returns the canonical uppercase wire name of the priority tier.
func (p Priority) String() string {
	switch p {
	case PriorityCritical:
		return "CRITICAL"
	case PriorityNormal:
		return "NORMAL"
	default:
		return "BEST_EFFORT"
	}
}

// PriorityFromProfile maps a TokenForge enforcement profile or explicit priority
// label into a scheduling priority tier.
func PriorityFromProfile(profile string) Priority {
	norm := strings.ToLower(strings.TrimSpace(profile))
	switch norm {
	case "regulated-fsi", "gov-sovereign", "sovereign", "critical", "tier-0", "p0":
		return PriorityCritical
	case "growth-builder", "best-effort", "best_effort", "sandbox", "free", "low", "p2":
		return PriorityBestEffort
	default:
		return PriorityNormal
	}
}

// PriorityFromMetadata derives priority from explicit priority override,
// enforcement profile, or tenant identifier strings (pure domain helper without net/http).
func PriorityFromMetadata(explicitPriority, enforcementProfile, tenantID string) Priority {
	if strings.TrimSpace(explicitPriority) != "" {
		return PriorityFromProfile(explicitPriority)
	}
	if strings.TrimSpace(enforcementProfile) != "" {
		return PriorityFromProfile(enforcementProfile)
	}
	t := strings.ToLower(strings.TrimSpace(tenantID))
	switch {
	case strings.Contains(t, "fsi"),
		strings.Contains(t, "bank"),
		strings.Contains(t, "gov"),
		strings.Contains(t, "sovereign"),
		strings.Contains(t, "komdigi"),
		strings.Contains(t, "ojk"):
		return PriorityCritical
	case strings.Contains(t, "growth"),
		strings.Contains(t, "builder"),
		strings.Contains(t, "sandbox"),
		strings.Contains(t, "startup"):
		return PriorityBestEffort
	default:
		return PriorityNormal
	}
}

// CoDelConfig configures the priority-aware Controlled Delay (CoDel) load shedder.
type CoDelConfig struct {
	// TargetDelay is the standing queue sojourn threshold before congestion is declared.
	TargetDelay time.Duration
	// Interval is the sliding observation window before entering dropping state.
	Interval time.Duration
	// MaxQueueDepth caps total waiting requests across all priority classes.
	MaxQueueDepth int
	// CriticalReserveSlots grants extra concurrency slots exclusively for CRITICAL traffic
	// so sovereign FSI/Gov requests survive saturation storms caused by lower tiers.
	CriticalReserveSlots int
	// BestEffortDropUtilization sheds BEST_EFFORT immediately once inflight/limit reaches this ratio.
	BestEffortDropUtilization float64
	// Clock allows deterministic time injection in unit tests.
	Clock func() time.Time
}

func (c CoDelConfig) withDefaults() CoDelConfig {
	if c.TargetDelay <= 0 {
		c.TargetDelay = 50 * time.Millisecond
	}
	if c.Interval <= 0 {
		c.Interval = 100 * time.Millisecond
	}
	if c.MaxQueueDepth <= 0 {
		c.MaxQueueDepth = 64
	}
	if c.CriticalReserveSlots < 0 {
		c.CriticalReserveSlots = 0
	}
	if c.BestEffortDropUtilization <= 0 || c.BestEffortDropUtilization > 1 {
		c.BestEffortDropUtilization = 0.75
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	return c
}

// PriorityCounters tracks admissions and sheds for a single priority tier.
type PriorityCounters struct {
	Admitted uint64 `json:"admitted"`
	Shed     uint64 `json:"shed"`
}

// CoDelSnapshot captures the live state of the priority-aware CoDel shedder.
type CoDelSnapshot struct {
	Dropping             bool                        `json:"dropping"`
	DropCount            uint64                      `json:"drop_count"`
	QueueDepth           int                         `json:"queue_depth"`
	MaxQueueDepth        int                         `json:"max_queue_depth"`
	TargetDelayMs        float64                     `json:"target_delay_ms"`
	IntervalMs           float64                     `json:"interval_ms"`
	LastSojournMs        float64                     `json:"last_sojourn_ms"`
	CriticalReserveSlots int                         `json:"critical_reserve_slots"`
	ByPriority           map[string]PriorityCounters `json:"by_priority"`
}

type waiter struct {
	priority   Priority
	enqueuedAt time.Time
	granted    chan func(rtt time.Duration, dropped bool)
	cancelled  bool
}

// CoDelShedder combines Nichols & Jacobson's Controlled Delay (CoDel) congestion
// control with strict priority queueing and Gradient2 adaptive concurrency limits.
//
// Priority guarantees under saturation:
//   - BEST_EFFORT is shed first (during high utilization or CoDel dropping state).
//   - NORMAL is shed next according to CoDel's 1/sqrt(dropCount) cadence or queue pressure.
//   - CRITICAL (regulated-fsi, gov-sovereign) is strictly prioritized on wakeup,
//     receives dedicated reserve headroom, and is never proactively shed by CoDel.
type CoDelShedder struct {
	mu      sync.Mutex
	cfg     CoDelConfig
	limiter *Gradient2Limiter

	// CoDel state machine variables
	firstAboveTime time.Time
	dropping       bool
	dropCount      uint64
	dropNext       time.Time
	lastSojourn    time.Duration

	// Priority queues (index by Priority)
	queues [3][]*waiter

	// Telemetry per priority
	admitted [3]uint64
	shed     [3]uint64
}

// NewCoDelShedder constructs a priority-aware CoDel load shedder wrapping grad.
// If grad is nil, a default Gradient2Limiter is created automatically.
func NewCoDelShedder(cfg CoDelConfig, grad *Gradient2Limiter) *CoDelShedder {
	resolved := cfg.withDefaults()
	if grad == nil {
		grad = NewGradient2(Gradient2Config{})
	}
	if resolved.CriticalReserveSlots == 0 {
		// Reserve 25% of initial limit (minimum 2 slots) exclusively for CRITICAL traffic.
		resolved.CriticalReserveSlots = max(2, grad.Limit()/4)
	}
	return &CoDelShedder{
		cfg:     resolved,
		limiter: grad,
	}
}

// Limiter returns the underlying Gradient2 adaptive concurrency limiter.
func (s *CoDelShedder) Limiter() *Gradient2Limiter {
	return s.limiter
}

// Admit acquires permission to execute a request of the given priority.
// When err == nil, the caller MUST invoke release(dropped) upon completion.
func (s *CoDelShedder) Admit(ctx context.Context, priority Priority) (release func(dropped bool), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	now := s.cfg.Clock()

	s.mu.Lock()
	// 1. Proactive shedding of BEST_EFFORT under high utilization or active congestion
	// so CRITICAL requests retain immediate headroom.
	if priority == PriorityBestEffort {
		lim := s.limiter.Limit()
		inf := s.limiter.Inflight()
		utilization := float64(inf) / float64(max(1, lim))
		if s.dropping || utilization >= s.cfg.BestEffortDropUtilization || s.totalQueueDepthLocked() > 0 {
			s.shed[priority]++
			s.mu.Unlock()
			return nil, ErrLoadShed
		}
	}

	// 2. Try immediate slot acquisition.
	// CRITICAL gets dedicated reserve slots above the normal adaptive limit.
	extra := 0
	if priority == PriorityCritical {
		extra = s.cfg.CriticalReserveSlots
	}
	if rel, ok := s.limiter.TryAcquireWithHeadroom(extra); ok {
		s.admitted[priority]++
		s.recordSojournLocked(0, now)
		s.mu.Unlock()
		return s.wrapRelease(now, rel), nil
	}

	// 3. Concurrency saturated: evaluate priority-aware queueing & CoDel shedding.
	qDepth := s.totalQueueDepthLocked()
	if s.shouldShedOnEnqueueLocked(priority, qDepth, now) {
		s.shed[priority]++
		s.mu.Unlock()
		return nil, ErrLoadShed
	}

	// Enqueue waiter into its priority lane.
	w := &waiter{
		priority:   priority,
		enqueuedAt: now,
		granted:    make(chan func(rtt time.Duration, dropped bool), 1),
	}
	s.queues[priority] = append(s.queues[priority], w)
	s.mu.Unlock()

	select {
	case rel := <-w.granted:
		if rel == nil {
			// Evicted by a higher-priority CRITICAL request while queue was full.
			return nil, ErrLoadShed
		}
		dequeuedAt := s.cfg.Clock()
		sojourn := dequeuedAt.Sub(w.enqueuedAt)

		s.mu.Lock()
		s.recordSojournLocked(sojourn, dequeuedAt)
		// If sojourn exceeded target while queued and CoDel is dropping, shed non-CRITICAL.
		if s.shouldShedOnDequeueLocked(priority, sojourn, dequeuedAt) {
			s.shed[priority]++
			s.mu.Unlock()
			// Return slot immediately without distorting RTT downward, and wake next waiter.
			rel(0, false)
			s.dispatchNextWaiter()
			return nil, ErrLoadShed
		}
		s.admitted[priority]++
		s.mu.Unlock()
		return s.wrapRelease(dequeuedAt, rel), nil

	case <-ctx.Done():
		s.mu.Lock()
		w.cancelled = true
		s.removeWaiterLocked(w)
		s.mu.Unlock()

		// Handle race where a slot was granted just as ctx cancelled.
		select {
		case rel := <-w.granted:
			if rel != nil {
				rel(0, false)
				s.dispatchNextWaiter()
			}
		default:
		}
		return nil, ctx.Err()
	}
}

func (s *CoDelShedder) wrapRelease(start time.Time, rel func(rtt time.Duration, dropped bool)) func(dropped bool) {
	var once sync.Once
	return func(dropped bool) {
		once.Do(func() {
			rtt := s.cfg.Clock().Sub(start)
			if rtt <= 0 {
				rtt = time.Microsecond
			}
			rel(rtt, dropped)
			s.dispatchNextWaiter()
		})
	}
}

// dispatchNextWaiter wakes the highest-priority waiting request (CRITICAL -> NORMAL -> BEST_EFFORT)
// whenever concurrency capacity is available.
func (s *CoDelShedder) dispatchNextWaiter() {
	s.mu.Lock()
	defer s.mu.Unlock()

	for p := PriorityCritical; p >= PriorityBestEffort; p-- {
		for len(s.queues[p]) > 0 {
			w := s.queues[p][0]
			if w.cancelled {
				s.queues[p] = s.queues[p][1:]
				continue
			}
			extra := 0
			if p == PriorityCritical {
				extra = s.cfg.CriticalReserveSlots
			}
			rel, ok := s.limiter.TryAcquireWithHeadroom(extra)
			if !ok {
				// Cannot acquire for this priority; if p == CRITICAL failed, lower priorities also fail.
				return
			}
			s.queues[p] = s.queues[p][1:]
			w.granted <- rel
			return
		}
	}
}

func (s *CoDelShedder) shouldShedOnEnqueueLocked(priority Priority, qDepth int, now time.Time) bool {
	if qDepth >= s.cfg.MaxQueueDepth {
		// Hard queue cap: even CRITICAL cannot allocate unbounded memory,
		// though we try evicting a lower-priority queued waiter first if possible.
		if priority == PriorityCritical && s.evictLowestWaiterLocked() {
			return false
		}
		return true
	}

	switch priority {
	case PriorityBestEffort:
		// Shed BEST_EFFORT aggressively whenever saturated or dropping.
		return true
	case PriorityNormal:
		normalCap := max(2, (s.cfg.MaxQueueDepth*3)/4)
		if qDepth >= normalCap {
			return true
		}
		if s.dropping && !now.Before(s.dropNext) {
			s.advanceDropScheduleLocked(now)
			return true
		}
		return false
	case PriorityCritical:
		// Never proactively shed CRITICAL on enqueue while queue has space.
		return false
	default:
		return false
	}
}

func (s *CoDelShedder) shouldShedOnDequeueLocked(priority Priority, sojourn time.Duration, now time.Time) bool {
	switch priority {
	case PriorityCritical:
		return false
	case PriorityBestEffort:
		return s.dropping || sojourn >= s.cfg.TargetDelay
	case PriorityNormal:
		if s.dropping && sojourn >= s.cfg.TargetDelay && !now.Before(s.dropNext) {
			s.advanceDropScheduleLocked(now)
			return true
		}
		return false
	default:
		return false
	}
}

// ObserveSojourn feeds an external sojourn delay measurement into the CoDel state machine.
// Exposed primarily for deterministic unit testing and external telemetry hooks.
func (s *CoDelShedder) ObserveSojourn(sojourn time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordSojournLocked(sojourn, s.cfg.Clock())
}

func (s *CoDelShedder) recordSojournLocked(sojourn time.Duration, now time.Time) {
	s.lastSojourn = sojourn
	if sojourn < s.cfg.TargetDelay {
		s.firstAboveTime = time.Time{}
		s.dropping = false
		return
	}

	if s.firstAboveTime.IsZero() {
		s.firstAboveTime = now.Add(s.cfg.Interval)
		return
	}

	if !now.Before(s.firstAboveTime) {
		if !s.dropping {
			s.dropping = true
			if s.dropCount == 0 {
				s.dropCount = 1
			}
			s.dropNext = now
		}
	}
}

func (s *CoDelShedder) advanceDropScheduleLocked(now time.Time) {
	s.dropCount++
	nextInterval := time.Duration(float64(s.cfg.Interval) / math.Sqrt(float64(s.dropCount)))
	if nextInterval < time.Millisecond {
		nextInterval = time.Millisecond
	}
	s.dropNext = now.Add(nextInterval)
}

func (s *CoDelShedder) evictLowestWaiterLocked() bool {
	for _, p := range []Priority{PriorityBestEffort, PriorityNormal} {
		if len(s.queues[p]) > 0 {
			// Evict newest waiter from lower priority tier to make room for CRITICAL.
			last := len(s.queues[p]) - 1
			victim := s.queues[p][last]
			victim.cancelled = true
			s.queues[p] = s.queues[p][:last]
			s.shed[p]++
			select {
			case victim.granted <- nil:
			default:
			}
			return true
		}
	}
	return false
}

func (s *CoDelShedder) removeWaiterLocked(target *waiter) {
	q := s.queues[target.priority]
	for i, w := range q {
		if w == target {
			s.queues[target.priority] = append(q[:i], q[i+1:]...)
			return
		}
	}
}

func (s *CoDelShedder) totalQueueDepthLocked() int {
	return len(s.queues[PriorityBestEffort]) + len(s.queues[PriorityNormal]) + len(s.queues[PriorityCritical])
}

// Snapshot returns a thread-safe telemetry copy of CoDel's state and per-priority stats.
func (s *CoDelShedder) Snapshot() CoDelSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return CoDelSnapshot{
		Dropping:             s.dropping,
		DropCount:            s.dropCount,
		QueueDepth:           s.totalQueueDepthLocked(),
		MaxQueueDepth:        s.cfg.MaxQueueDepth,
		TargetDelayMs:        math.Round((float64(s.cfg.TargetDelay)/1e6)*1000) / 1000,
		IntervalMs:           math.Round((float64(s.cfg.Interval)/1e6)*1000) / 1000,
		LastSojournMs:        math.Round((float64(s.lastSojourn)/1e6)*1000) / 1000,
		CriticalReserveSlots: s.cfg.CriticalReserveSlots,
		ByPriority: map[string]PriorityCounters{
			PriorityCritical.String():   {Admitted: s.admitted[PriorityCritical], Shed: s.shed[PriorityCritical]},
			PriorityNormal.String():     {Admitted: s.admitted[PriorityNormal], Shed: s.shed[PriorityNormal]},
			PriorityBestEffort.String(): {Admitted: s.admitted[PriorityBestEffort], Shed: s.shed[PriorityBestEffort]},
		},
	}
}
