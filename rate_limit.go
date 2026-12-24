package author

import (
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	// loginMaxIpFailures consecutive failures from one IP within the window
	// lock that IP out.
	loginMaxIpFailures = 5
	// loginFailureWindow is how far back failures are counted.
	loginFailureWindow = 15 * time.Minute
	// loginLockout is how long a threshold breach blocks attempts.
	loginLockout = 15 * time.Minute

	// loginMaxTrackedIPs bounds the tracked-IP map so a flood of distinct
	// source addresses cannot grow it without limit.
	loginMaxTrackedIPs = 256
)

type loginAttempts struct {
	failures    []time.Time
	lockedUntil time.Time
	lastSeen    time.Time
}

// loginLimiter counts failed logins per IP and locks an IP out after a
// threshold. In-memory and per-process by design: state resets on restart and
// is not shared across instances.
type loginLimiter struct {
	mtx         sync.Mutex
	remoteAddrs map[string]*loginAttempts
	now         func() time.Time // indirection for tests
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{
		remoteAddrs: make(map[string]*loginAttempts),
		now:         time.Now,
	}
}

// clientRemoteAddr returns the client IP for rate limiting: X-Forwarded-For
// when useFwdRemoteAddr is set (safe only behind a proxy like Caddy that
// replaces client-supplied values), else the connection address.
func (sb *SessionBouncer) clientRemoteAddr(r *http.Request) string {
	if sb.useFwdRemoteAddr {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			return xff
		}
	}
	if ip, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return ip
	}
	return r.RemoteAddr
}

// prune drops failures older than the window. Caller holds mtx.
func (l *loginLimiter) prune(at *loginAttempts, now time.Time) {
	cutoff := now.Add(-loginFailureWindow)
	kept := at.failures[:0]
	for _, t := range at.failures {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	at.failures = kept
}

// check reports whether an attempt from ip is allowed. It returns
// ErrTooManyAttempts while the IP is locked out.
func (l *loginLimiter) check(ip string) error {
	l.mtx.Lock()
	defer l.mtx.Unlock()

	now := l.now()
	if at, ok := l.remoteAddrs[ip]; ok && now.Before(at.lockedUntil) {
		return ErrTooManyAttempts
	}
	return nil
}

// recordFailure counts a failed attempt from ip and locks it out on threshold
// breach, then reclaims cooled-off entries and bounds the map size.
func (l *loginLimiter) recordFailure(ip string) {
	l.mtx.Lock()
	defer l.mtx.Unlock()

	now := l.now()
	at, ok := l.remoteAddrs[ip]
	if !ok {
		at = &loginAttempts{}
		l.remoteAddrs[ip] = at
	}
	l.prune(at, now)
	at.failures = append(at.failures, now)
	at.lastSeen = now

	if len(at.failures) >= loginMaxIpFailures {
		at.lockedUntil = now.Add(loginLockout)
		at.failures = nil
		slog.Debug("author: login locked", "ip", ip)
	}

	l.sweepExpired(now)
	l.evictOverCap(now)
}

// retryAfter reports how long ip stays locked out (0 when not locked).
func (l *loginLimiter) retryAfter(ip string) time.Duration {
	l.mtx.Lock()
	defer l.mtx.Unlock()

	now := l.now()
	if at, ok := l.remoteAddrs[ip]; ok && now.Before(at.lockedUntil) {
		return at.lockedUntil.Sub(now)
	}
	return 0
}

// sweepExpired drops entries with no recent activity that are not locked.
func (l *loginLimiter) sweepExpired(now time.Time) {
	for ip, at := range l.remoteAddrs {
		if now.Sub(at.lastSeen) > loginFailureWindow && !now.Before(at.lockedUntil) {
			delete(l.remoteAddrs, ip)
		}
	}
}

// evictOverCap bounds the map, dropping the least recently seen entry.
// Unlocked entries go first: a locked entry is exactly what an attacker
// wants shed, so it is evicted only when every entry is locked.
func (l *loginLimiter) evictOverCap(now time.Time) {
	for len(l.remoteAddrs) > loginMaxTrackedIPs {
		oldestIP, oldest, found := "", time.Time{}, false
		for ip, at := range l.remoteAddrs {
			if now.Before(at.lockedUntil) {
				continue
			}
			if !found || at.lastSeen.Before(oldest) {
				oldestIP, oldest, found = ip, at.lastSeen, true
			}
		}
		if !found {
			for ip, at := range l.remoteAddrs {
				if !found || at.lastSeen.Before(oldest) {
					oldestIP, oldest, found = ip, at.lastSeen, true
				}
			}
		}
		delete(l.remoteAddrs, oldestIP)
	}
}
