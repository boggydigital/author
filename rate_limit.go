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
	// loginMaxUserFailures consecutive failures for one username across all
	// IPs within the window lock that username out.
	loginMaxUserFailures = 10
	// loginFailureWindow is how far back failures are counted.
	loginFailureWindow = 15 * time.Minute
	// loginLockout is how long a threshold breach blocks attempts.
	loginLockout = 15 * time.Minute
)

type loginAttempts struct {
	failures    []time.Time
	lockedUntil time.Time
}

// loginLimiter counts failed logins per IP and per username and locks
// either side out after a threshold. In-memory and per-process by design: a
// shared limiter belongs in front of the service, not inside the module.
type loginLimiter struct {
	mtx         sync.Mutex
	remoteAddrs map[string]*loginAttempts
	users       map[string]*loginAttempts
	now         func() time.Time // indirection for tests
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{
		remoteAddrs: make(map[string]*loginAttempts),
		users:       make(map[string]*loginAttempts),
		now:         time.Now,
	}
}

func clientRemoteAddr(r *http.Request) string {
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

// check reports whether an attempt for (ip, username) is allowed. It returns
// ErrTooManyAttempts when either side is locked out.
func (l *loginLimiter) check(ip, username string) error {
	l.mtx.Lock()
	defer l.mtx.Unlock()

	now := l.now()
	locked := func(m map[string]*loginAttempts, key string) bool {
		at, ok := m[key]
		return ok && now.Before(at.lockedUntil)
	}
	if locked(l.remoteAddrs, ip) || locked(l.users, username) {
		return ErrTooManyAttempts
	}
	return nil
}

// recordFailure counts a failed attempt and locks out on threshold breach.
func (l *loginLimiter) recordFailure(ip, username string) {
	l.mtx.Lock()
	defer l.mtx.Unlock()

	now := l.now()
	bump := func(m map[string]*loginAttempts, key string, max int) bool {
		at, ok := m[key]
		if !ok {
			at = &loginAttempts{}
			m[key] = at
		}
		l.prune(at, now)
		at.failures = append(at.failures, now)
		if len(at.failures) >= max {
			at.lockedUntil = now.Add(loginLockout)
			at.failures = nil
			return true
		}
		return false
	}
	// both bumps must run: || would short-circuit the username side
	lockedIp := bump(l.remoteAddrs, ip, loginMaxIpFailures)
	lockedUser := bump(l.users, username, loginMaxUserFailures)
	if lockedIp || lockedUser {
		slog.Debug("author: login locked",
			"ip", ip,
			"username", username,
			"ipLocked", lockedIp,
			"userLocked", lockedUser,
		)
	}
}

// recordSuccess clears the failure history for both sides.
func (l *loginLimiter) recordSuccess(ip, username string) {
	l.mtx.Lock()
	defer l.mtx.Unlock()

	delete(l.remoteAddrs, ip)
	delete(l.users, username)
}
