package app

import (
	"errors"
	"testing"
	"testing/quick"
	"time"
)

var (
	t0       = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	errProbe = errors.New("timeout")
)

func probeOK() error   { return nil }
func probeFail() error { return errProbe }

func mustNotProbe(t *testing.T) func() error {
	return func() error { t.Fatal("probe must not run"); return nil }
}

func TestCheckWaitsDuringGrace(t *testing.T) {
	var m monitor
	v, _ := m.check(t0.Add(handshakeGrace-time.Second), t0, time.Time{}, mustNotProbe(t))
	if v != verdictWait {
		t.Fatalf("verdict = %v, want wait", v)
	}
}

// Regression: the handshake can complete before Apply returns. appliedAt is
// recorded before configuring, so a handshake right after it is fresh.
func TestCheckHandshakeRightAfterApplyIsFresh(t *testing.T) {
	var m monitor
	v, reason := m.check(t0.Add(handshakeGrace), t0, t0.Add(time.Millisecond), probeOK)
	if v != verdictHealthy {
		t.Fatalf("verdict = %v (%s), want healthy", v, reason)
	}
}

// Regression: after switching endpoints, an old handshake must not count.
func TestCheckIgnoresHandshakeBeforeReconfiguration(t *testing.T) {
	var m monitor
	applied := t0.Add(time.Minute)
	v, _ := m.check(applied.Add(handshakeGrace), applied, t0, mustNotProbe(t))
	if v != verdictUnhealthy {
		t.Fatalf("verdict = %v, want unhealthy", v)
	}
}

func TestCheckStaleHandshake(t *testing.T) {
	m := monitor{healthy: true}
	now := t0.Add(time.Hour)
	v, _ := m.check(now, t0, now.Add(-handshakeMaxAge), mustNotProbe(t))
	if v != verdictUnhealthy || m.healthy {
		t.Fatalf("verdict = %v healthy = %v, want unhealthy", v, m.healthy)
	}
}

// Regression: a deleted registration keeps handshaking while carrying no
// data; only the probe notices. One failure is tolerated, two are not.
func TestCheckProbeFailureToleratedOnce(t *testing.T) {
	var m monitor
	now := t0.Add(handshakeGrace)
	if v, _ := m.check(now, t0, now, probeOK); v != verdictHealthy {
		t.Fatalf("first check = %v", v)
	}
	now = now.Add(probeInterval)
	if v, _ := m.check(now, t0, now, probeFail); v != verdictTolerate {
		t.Fatalf("first failure = %v, want tolerate", v)
	}
	now = now.Add(checkInterval) // re-probed on the next tick, not after probeInterval
	if v, _ := m.check(now, t0, now, probeFail); v != verdictUnhealthy {
		t.Fatalf("second failure = %v, want unhealthy", v)
	}
}

func TestCheckToleranceResetsAfterSuccess(t *testing.T) {
	var m monitor
	now := t0.Add(handshakeGrace)
	m.check(now, t0, now, probeOK)
	for i := 0; i < 3; i++ {
		now = now.Add(probeInterval)
		if v, _ := m.check(now, t0, now, probeFail); v != verdictTolerate {
			t.Fatalf("round %d failure = %v, want tolerate", i, v)
		}
		now = now.Add(checkInterval)
		if v, _ := m.check(now, t0, now, probeOK); v != verdictHealthy {
			t.Fatalf("round %d recovery = %v, want healthy", i, v)
		}
	}
}

func TestCheckProbeRateLimitedWhileHealthy(t *testing.T) {
	var m monitor
	now := t0.Add(handshakeGrace)
	m.check(now, t0, now, probeOK)
	if v, _ := m.check(now.Add(probeInterval-time.Second), t0, now, mustNotProbe(t)); v != verdictHealthy {
		t.Fatalf("verdict = %v, want healthy without probing", v)
	}
}

func TestUnhealthyNeverTolerates(t *testing.T) {
	var m monitor // starts unhealthy
	now := t0.Add(handshakeGrace)
	if v, _ := m.check(now, t0, now, probeFail); v != verdictUnhealthy {
		t.Fatalf("verdict = %v, want unhealthy", v)
	}
}

// Property: whatever happens, check never calls the probe during the grace
// period and returns unhealthy without probing when the handshake is stale.
func TestCheckProperties(t *testing.T) {
	f := func(healthy, tolerated bool, sinceApply, hsAge uint16) bool {
		m := monitor{healthy: healthy, tolerated: tolerated}
		now := t0.Add(time.Hour)
		applied := now.Add(-time.Duration(sinceApply) * time.Second)
		hs := now.Add(-time.Duration(hsAge) * time.Second)
		probed := false
		v, _ := m.check(now, applied, hs, func() error { probed = true; return nil })
		if now.Sub(applied) < handshakeGrace {
			return v == verdictWait && !probed
		}
		if now.Sub(hs) >= handshakeMaxAge {
			return v == verdictUnhealthy && !probed && !m.healthy
		}
		return v != verdictWait
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPlanStep(t *testing.T) {
	cases := []struct {
		stage, n int
		want     step
	}{
		{0, 8, stepCheckRegistration},
		{1, 8, stepRotateEndpoint},
		{7, 8, stepRotateEndpoint},
		{8, 8, stepRebuild},
		{9, 8, stepExit},
		{0, 1, stepCheckRegistration}, // fixed endpoint: no rotation
		{1, 1, stepRebuild},
		{2, 1, stepExit},
	}
	for _, c := range cases {
		if got := planStep(c.stage, c.n); got != c.want {
			t.Errorf("planStep(%d, %d) = %v, want %v", c.stage, c.n, got, c.want)
		}
	}
}

// Property: a full repair cycle checks the registration first, rotates
// through every other endpoint exactly once, rebuilds once, then exits.
func TestRepairCycleProperty(t *testing.T) {
	f := func(n8 uint8) bool {
		n := int(n8%16) + 1
		m := monitor{}
		counts := map[step]int{}
		var order []step
		for i := 0; i < n+2; i++ {
			s := m.nextStep(n)
			counts[s]++
			order = append(order, s)
		}
		return order[0] == stepCheckRegistration &&
			counts[stepRotateEndpoint] == n-1 &&
			counts[stepRebuild] == 1 &&
			order[len(order)-1] == stepExit
	}
	if err := quick.Check(f, nil); err != nil {
		t.Fatal(err)
	}
}

// A new failure after recovery starts the cycle from the registration check.
func TestStageResetsAfterRecovery(t *testing.T) {
	var m monitor
	now := t0.Add(handshakeGrace)
	m.check(now, t0, now, probeFail)
	m.nextStep(4)
	m.nextStep(4)
	m.check(now, t0, now, probeOK)
	if m.stage != 0 {
		t.Fatalf("stage = %d after recovery, want 0", m.stage)
	}
}
