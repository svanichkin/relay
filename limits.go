package main

import (
	"sync"
	"time"
)

// sweepGap is how often the limiter forgets what is too old to count.
const sweepGap = time.Minute

// limiter keeps callers from asking too often, and a phone from being
// woken too often by all of them together:
//
//   - which: a caller once in whichGap;
//   - wake: a phone by one caller once in pairGap; callerHour wakes a
//     caller in an hour; phoneMinute wakes of one phone in a minute and
//     phoneHour in an hour, whoever asks (an address costs nothing: with
//     limits per caller alone, a thousand addresses ring one phone a
//     thousand times);
//   - work: each taken once (else one work found pays for every ask of
//     its minutes).
//
// What is too old to count is forgotten once in sweepGap, so the maps hold
// the last hour's at most.
type limiter struct {
	mu      sync.Mutex
	pairs   map[[2]string]time.Time
	callers map[string][]time.Time // the wakes each caller asked, the last hour's
	phones  map[string][]time.Time // the wakes of each phone, the last hour's
	whiches map[string]time.Time
	spent   map[int64]map[[32]byte]bool // the work taken, by its minute
	swept   time.Time
}

func newLimiter() *limiter {
	return &limiter{pairs: map[[2]string]time.Time{}, callers: map[string][]time.Time{}, phones: map[string][]time.Time{},
		whiches: map[string]time.Time{}, spent: map[int64]map[[32]byte]bool{}}
}

// spend takes a caller's work for op: right, of now's minutes (workOK),
// and not taken before.
func (l *limiter) spend(caller, op string, minute int64, nonce uint64, now time.Time) bool {
	if !workOK(caller, op, minute, nonce, now) {
		return false
	}
	h := workHash(caller, op, minute, nonce)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(now)
	if l.spent[minute][h] {
		return false
	}
	if l.spent[minute] == nil {
		l.spent[minute] = map[[32]byte]bool{}
	}
	l.spent[minute][h] = true
	return true
}

// allowWhich lets a caller ask which once in whichGap.
func (l *limiter) allowWhich(caller string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(now)
	if t, ok := l.whiches[caller]; ok && now.Sub(t) < whichGap {
		return false
	}
	l.whiches[caller] = now
	return true
}

// allow lets caller wake to now, and counts it.
func (l *limiter) allow(caller, to string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(now)
	k := [2]string{caller, to}
	if t, ok := l.pairs[k]; ok && now.Sub(t) < pairGap {
		return false
	}
	if within(l.callers[caller], now, time.Hour) >= callerHour ||
		within(l.phones[to], now, time.Hour) >= phoneHour ||
		within(l.phones[to], now, time.Minute) >= phoneMinute {
		return false
	}
	l.pairs[k] = now
	l.callers[caller] = append(l.callers[caller], now)
	l.phones[to] = append(l.phones[to], now)
	return true
}

// within is how many of ts are less than d before now.
func within(ts []time.Time, now time.Time, d time.Duration) int {
	n := 0
	for _, t := range ts {
		if now.Sub(t) < d {
			n++
		}
	}
	return n
}

// sweep forgets what no longer counts, once in sweepGap.
func (l *limiter) sweep(now time.Time) {
	if now.Sub(l.swept) < sweepGap {
		return
	}
	l.swept = now
	for k, t := range l.pairs {
		if now.Sub(t) >= pairGap {
			delete(l.pairs, k)
		}
	}
	for _, m := range []map[string][]time.Time{l.callers, l.phones} {
		for k, ts := range m {
			var keep []time.Time
			for _, t := range ts {
				if now.Sub(t) < time.Hour {
					keep = append(keep, t)
				}
			}
			if keep == nil {
				delete(m, k)
			} else {
				m[k] = keep
			}
		}
	}
	for c, t := range l.whiches {
		if now.Sub(t) >= whichGap {
			delete(l.whiches, c)
		}
	}
	for m := range l.spent {
		if m < workMinute(now)-1 { // no longer taken (workOK)
			delete(l.spent, m)
		}
	}
}
