package app

import "time"

const (
	checkInterval   = 10 * time.Second
	handshakeGrace  = 20 * time.Second
	handshakeMaxAge = 180 * time.Second
	probeInterval   = 30 * time.Second
	probeTimeout    = 8 * time.Second
)

// verdict is the outcome of one watchdog check.
type verdict int

const (
	verdictWait      verdict = iota // too early after (re)configuration
	verdictHealthy                  // handshake fresh and probe ok (or not due)
	verdictTolerate                 // first probe failure while healthy
	verdictUnhealthy                // act: run the current repair step
)

// monitor holds the watchdog state. It is free of I/O so that the decision
// logic can be tested; the probe is injected.
type monitor struct {
	healthy   bool
	tolerated bool // one probe failure already forgiven
	stage     int  // next repair step while unhealthy
	lastProbe time.Time
}

// check evaluates one tick. appliedAt is when the current tunnel
// configuration was written (recorded before writing it); probe is only
// called when needed.
func (m *monitor) check(now, appliedAt, lastHandshake time.Time, probe func() error) (verdict, string) {
	if now.Sub(appliedAt) < handshakeGrace {
		return verdictWait, ""
	}
	switch {
	case lastHandshake.IsZero(), now.Sub(lastHandshake) >= handshakeMaxAge:
		return m.fail("no recent handshake")
	case !m.healthy && lastHandshake.Before(appliedAt):
		// A handshake from before the last reconfiguration says nothing
		// about the new endpoint.
		return m.fail("no handshake since reconfiguration")
	}
	if m.healthy && now.Sub(m.lastProbe) < probeInterval {
		return verdictHealthy, ""
	}
	if err := probe(); err != nil {
		m.lastProbe = time.Time{} // probe again on the next tick
		if m.healthy && !m.tolerated {
			m.tolerated = true
			return verdictTolerate, err.Error()
		}
		return m.fail("probe failed: " + err.Error())
	}
	m.lastProbe = now
	m.healthy, m.tolerated, m.stage = true, false, 0
	return verdictHealthy, ""
}

func (m *monitor) fail(reason string) (verdict, string) {
	if m.healthy {
		m.stage = 0
	}
	m.healthy, m.tolerated = false, false
	return verdictUnhealthy, reason
}

// nextStep returns the repair step to run and advances the stage.
func (m *monitor) nextStep(endpoints int) step {
	s := planStep(m.stage, endpoints)
	m.stage++
	return s
}

// step is one repair action.
type step int

const (
	stepCheckRegistration step = iota // re-register at once if it was deleted
	stepRotateEndpoint                // try the next endpoint candidate
	stepRebuild                       // fetch config and rebuild the tunnel
	stepExit                          // give up; Docker restarts the container
)

func (s step) String() string {
	return [...]string{"check registration", "rotate endpoint", "rebuild", "exit"}[s]
}

// planStep maps a repair stage to an action, given n endpoint candidates:
//
//	0        check registration
//	1..n-1   rotate endpoint
//	n        rebuild
//	n+1..    exit
func planStep(stage, n int) step {
	switch {
	case stage <= 0:
		return stepCheckRegistration
	case stage < n:
		return stepRotateEndpoint
	case stage == n:
		return stepRebuild
	default:
		return stepExit
	}
}
