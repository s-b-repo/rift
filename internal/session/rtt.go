package session

import (
	"sync"
	"time"
)

const (
	initialRTO = 250 * time.Millisecond
	minRTO     = 40 * time.Millisecond
	maxRTO     = 4 * time.Second
	clockGran  = 15 * time.Millisecond
)

// RTTEstimator implements RFC 6298 Jacobson/Karels SRTT, RTTVAR, and adaptive RTO calculation.
type RTTEstimator struct {
	mu          sync.Mutex
	initialized bool
	srtt        time.Duration
	rttvar      time.Duration
	rto         time.Duration
	latest      time.Duration
}

func NewRTTEstimator() *RTTEstimator {
	return &RTTEstimator{
		rto: initialRTO,
	}
}

// Observe incorporates a fresh RTT measurement (must exclude retransmitted packets per Karn's algorithm).
func (e *RTTEstimator) Observe(sample time.Duration) {
	if sample <= 0 {
		sample = time.Millisecond
	}
	if sample > 30*time.Second {
		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.latest = sample
	if !e.initialized {
		e.initialized = true
		e.srtt = sample
		e.rttvar = sample / 2
	} else {
		diff := e.srtt - sample
		if diff < 0 {
			diff = -diff
		}
		// RTTVAR = 3/4 * RTTVAR + 1/4 * |SRTT - R'|
		e.rttvar = (3*e.rttvar + diff) / 4
		// SRTT = 7/8 * SRTT + 1/8 * R'
		e.srtt = (7*e.srtt + sample) / 8
	}

	k := 4 * e.rttvar
	if k < clockGran {
		k = clockGran
	}
	rto := e.srtt + k
	if rto < minRTO {
		rto = minRTO
	}
	if rto > maxRTO {
		rto = maxRTO
	}
	e.rto = rto
}

func (e *RTTEstimator) RTO() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rto
}

func (e *RTTEstimator) SRTT() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.srtt
}

func (e *RTTEstimator) Latest() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.latest
}
