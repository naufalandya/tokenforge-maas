package limiter_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/naufalandya/tokenforge-gateway/internal/limiter"
)

func TestGradient2ShrinksUnderLatencySpikeAndDrops(t *testing.T) {
	g := limiter.NewGradient2(limiter.Gradient2Config{
		InitialLimit: 40,
		MinLimit:     5,
		MaxLimit:     100,
		Smoothing:    0.25,
		LongWindow:   200,
		RttTolerance: 1.1,
	})

	// Establish a healthy 10ms baseline RTT.
	for range 30 {
		g.OnSample(10*time.Millisecond, 10, false)
	}
	beforeSpike := g.Limit()

	// Inject severe queueing latency spike (120ms vs 10ms baseline).
	for range 25 {
		g.OnSample(120*time.Millisecond, 40, false)
	}
	afterSpike := g.Limit()

	if afterSpike >= beforeSpike {
		t.Fatalf("expected Gradient2 limit to shrink under RTT spike: before=%d after=%d", beforeSpike, afterSpike)
	}

	// Inject explicit upstream drops; limit must shrink further but never below MinLimit.
	for range 20 {
		g.OnSample(0, 10, true)
	}
	afterDrops := g.Limit()
	if afterDrops > afterSpike {
		t.Fatalf("expected limit to shrink or hold at MinLimit on drops: afterSpike=%d afterDrops=%d", afterSpike, afterDrops)
	}
	if afterDrops < 5 {
		t.Fatalf("limit violated MinLimit=5: got %d", afterDrops)
	}

	snap := g.Snapshot()
	if snap.LastGradient >= 1.0 {
		t.Fatalf("expected last_gradient < 1.0 after congestion/drops, got %v", snap.LastGradient)
	}
}

func TestGradient2GrowsUnderHealthyLoad(t *testing.T) {
	g := limiter.NewGradient2(limiter.Gradient2Config{
		InitialLimit: 10,
		MinLimit:     4,
		MaxLimit:     50,
		Smoothing:    0.25,
		LongWindow:   100,
		RttTolerance: 1.2,
	})

	// High utilization with stable low RTT should expand concurrency via Little's Law headroom.
	for range 40 {
		lim := g.Limit()
		g.OnSample(15*time.Millisecond, lim, false)
	}

	grown := g.Limit()
	if grown <= 10 {
		t.Fatalf("expected Gradient2 limit to grow above initial 10 under healthy load, got %d", grown)
	}
	if grown > 50 {
		t.Fatalf("expected Gradient2 limit to respect MaxLimit=50, got %d", grown)
	}
}

func TestGradient2ConcurrentAcquireRelease(t *testing.T) {
	g := limiter.NewGradient2(limiter.Gradient2Config{
		InitialLimit: 8,
		MinLimit:     4,
		MaxLimit:     32,
	})

	var wg sync.WaitGroup
	var maxObserved atomic.Int32

	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				rel, ok := g.TryAcquire()
				if !ok {
					time.Sleep(time.Millisecond)
					continue
				}
				cur := int32(g.Inflight())
				for {
					prev := maxObserved.Load()
					if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(2 * time.Millisecond)
				rel(2*time.Millisecond, false)
			}
		}()
	}
	wg.Wait()

	if g.Inflight() != 0 {
		t.Fatalf("expected inflight to return to 0, got %d", g.Inflight())
	}
	if maxObserved.Load() == 0 {
		t.Fatalf("expected concurrent acquisitions to occur")
	}
}

func TestCoDelProtectsCriticalOverBestEffortAndNormal(t *testing.T) {
	now := time.Date(2026, 12, 26, 5, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	grad := limiter.NewGradient2(limiter.Gradient2Config{
		InitialLimit: 2,
		MinLimit:     2,
		MaxLimit:     8,
	})
	shedder := limiter.NewCoDelShedder(limiter.CoDelConfig{
		TargetDelay:          30 * time.Millisecond,
		Interval:             50 * time.Millisecond,
		MaxQueueDepth:        8,
		CriticalReserveSlots: 2,
		Clock:                clock,
	}, grad)

	// Saturate the 2 normal concurrency slots.
	rel1, err := shedder.Admit(context.Background(), limiter.PriorityNormal)
	if err != nil {
		t.Fatalf("unexpected error acquiring slot 1: %v", err)
	}
	rel2, err := shedder.Admit(context.Background(), limiter.PriorityNormal)
	if err != nil {
		t.Fatalf("unexpected error acquiring slot 2: %v", err)
	}

	// Drive CoDel into dropping state with sustained sojourn delay above TargetDelay.
	shedder.ObserveSojourn(80 * time.Millisecond)
	advance(60 * time.Millisecond)
	shedder.ObserveSojourn(90 * time.Millisecond)

	if !shedder.Snapshot().Dropping {
		t.Fatalf("expected CoDel shedder to enter dropping state after sustained sojourn delay")
	}

	// BEST_EFFORT (growth-builder) MUST be shed immediately.
	bePriority := limiter.PriorityFromProfile("growth-builder")
	if bePriority != limiter.PriorityBestEffort {
		t.Fatalf("expected growth-builder -> BEST_EFFORT, got %s", bePriority)
	}
	if _, err := shedder.Admit(context.Background(), bePriority); !errors.Is(err, limiter.ErrLoadShed) {
		t.Fatalf("expected BEST_EFFORT to be shed under saturation, got %v", err)
	}

	// NORMAL MUST be shed when CoDel is dropping and dropNext has elapsed.
	if _, err := shedder.Admit(context.Background(), limiter.PriorityNormal); !errors.Is(err, limiter.ErrLoadShed) {
		t.Fatalf("expected NORMAL to be shed in CoDel dropping state, got %v", err)
	}

	// CRITICAL (regulated-fsi & gov-sovereign) MUST STILL BE ADMITTED via protected headroom!
	fsiPriority := limiter.PriorityFromProfile("regulated-fsi")
	govPriority := limiter.PriorityFromProfile("gov-sovereign")
	if fsiPriority != limiter.PriorityCritical || govPriority != limiter.PriorityCritical {
		t.Fatalf("expected regulated-fsi and gov-sovereign to map to CRITICAL")
	}

	relFSI, err := shedder.Admit(context.Background(), fsiPriority)
	if err != nil {
		t.Fatalf("expected CRITICAL (regulated-fsi) to survive saturation, got err=%v", err)
	}
	relGov, err := shedder.Admit(context.Background(), govPriority)
	if err != nil {
		t.Fatalf("expected CRITICAL (gov-sovereign) to survive saturation, got err=%v", err)
	}

	relFSI(false)
	relGov(false)
	rel1(false)
	rel2(false)

	snap := shedder.Snapshot()
	if snap.ByPriority["CRITICAL"].Admitted != 2 || snap.ByPriority["CRITICAL"].Shed != 0 {
		t.Fatalf("unexpected CRITICAL counters: %+v", snap.ByPriority["CRITICAL"])
	}
	if snap.ByPriority["BEST_EFFORT"].Shed < 1 {
		t.Fatalf("expected BEST_EFFORT sheds >= 1, got %+v", snap.ByPriority["BEST_EFFORT"])
	}
	if snap.ByPriority["NORMAL"].Shed < 1 {
		t.Fatalf("expected NORMAL sheds >= 1, got %+v", snap.ByPriority["NORMAL"])
	}
}

func TestCoDelPriorityMetadataAndContextCancel(t *testing.T) {
	if got := limiter.PriorityFromMetadata("", "", "bank-mandiri-fsi"); got != limiter.PriorityCritical {
		t.Fatalf("expected bank-mandiri-fsi -> CRITICAL, got %s", got)
	}
	if got := limiter.PriorityFromMetadata("", "", "startup-builder-01"); got != limiter.PriorityBestEffort {
		t.Fatalf("expected startup-builder-01 -> BEST_EFFORT, got %s", got)
	}
	if got := limiter.PriorityFromMetadata("critical", "growth-builder", "startup"); got != limiter.PriorityCritical {
		t.Fatalf("expected explicit priority override -> CRITICAL, got %s", got)
	}

	grad := limiter.NewGradient2(limiter.Gradient2Config{InitialLimit: 1, MinLimit: 1, MaxLimit: 4})
	shedder := limiter.NewCoDelShedder(limiter.CoDelConfig{
		TargetDelay:          50 * time.Millisecond,
		Interval:             100 * time.Millisecond,
		MaxQueueDepth:        4,
		CriticalReserveSlots: 1,
	}, grad)

	// Hold both normal + critical reserve slots so the next CRITICAL must wait in queue.
	r1, err := shedder.Admit(context.Background(), limiter.PriorityNormal)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	r2, err := shedder.Admit(context.Background(), limiter.PriorityCritical)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err := shedder.Admit(ctx, limiter.PriorityCritical); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}

	r2(false)
	r1(false)

	if grad.Inflight() != 0 {
		t.Fatalf("expected inflight=0 after cleanup, got %d", grad.Inflight())
	}
}
