package author

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	// loginMaxIpFailures consecutive failures from one IP within the window
	// lock that IP out. Successes do not reset the count, so five typos in
	// the window lock the IP even if a login succeeded in between — an
	// acceptable trade for a personal service.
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

// clientRemoteAddr returns the client IP for rate limiting: the caller's
// remoteAddrFunc result when set (and non-empty), else the connection address,
// normalized so IPv6 clients key on their /64 prefix.
func (sb *SessionBouncer) clientRemoteAddr(r *http.Request) string {
	addr := ""
	if sb.remoteAddrFunc != nil {
		addr = sb.remoteAddrFunc(r)
	}
	if addr == "" {
		if ip, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			addr = ip
		} else {
			addr = r.RemoteAddr
		}
	}
	return normalizeClientAddr(addr)
}

// normalizeClientAddr canonicalizes addr and keys IPv6 on its /64 prefix, so
// a client rotating within its home /64 allocation cannot evade the per-IP
// lockout by cycling addresses. Unparseable input is returned unchanged.
func normalizeClientAddr(addr string) string {
	parsed, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	if parsed.Is4() || parsed.Is4In6() {
		return parsed.String()
	}
	return netip.PrefixFrom(parsed, 64).Masked().String()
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
