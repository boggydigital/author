package author

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func postLogin(t *testing.T, sb *SessionBouncer, remoteAddr, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{UsernameParam: {username}, PasswordParam: {password}}
	r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = remoteAddr
	w := httptest.NewRecorder()
	sb.PostApiUsernamePassword(w, r)
	return w
}

func TestLoginRateLimitPerIP(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	for i := range loginMaxIpFailures {
		w := postLogin(t, sb, "192.0.2.1:1234", "alice", "wrong")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: status = %d, want 401", i+1, w.Code)
		}
	}

	w := postLogin(t, sb, "192.0.2.1:1234", "alice", "pw-alice") // correct password, still blocked
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 after %d failures", w.Code, loginMaxIpFailures)
	}
	want := fmt.Sprintf("%d", int(loginLockout.Seconds()))
	if got := w.Header().Get("Retry-After"); got != want {
		t.Errorf("Retry-After = %q, want %q", got, want)
	}
}

func TestLoginSuccessDoesNotResetFailures(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	const ip = "192.0.2.2:1234"

	// the alternate-failures-with-one-success attack: a success must not
	// clear the history, or the threshold is never reached
	for range loginMaxIpFailures - 1 {
		postLogin(t, sb, ip, "alice", "wrong")
	}
	if w := postLogin(t, sb, ip, "alice", "pw-alice"); w.Code != http.StatusOK {
		t.Fatalf("success: status = %d, want 200", w.Code)
	}
	postLogin(t, sb, ip, "alice", "wrong") // threshold reached: locks
	if w := postLogin(t, sb, ip, "alice", "wrong"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 (success must not reset failures)", w.Code)
	}
}

func TestLoginRateLimitIPsIndependent(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	for range loginMaxIpFailures {
		postLogin(t, sb, "192.0.2.3:1234", "alice", "wrong")
	}
	// a different IP is unaffected
	if w := postLogin(t, sb, "192.0.2.4:1234", "alice", "pw-alice"); w.Code != http.StatusOK {
		t.Fatalf("other IP blocked: status = %d, want 200", w.Code)
	}
}

func TestLoginNoUsernameLockout(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	// failures for one username across rotating IPs must not lock the
	// username (an account-DoS vector): only each IP locks itself
	for i := range 30 {
		remote := fmt.Sprintf("198.51.100.%d:1234", i%9+1)
		postLogin(t, sb, remote, "alice", "wrong")
	}
	// alice still logs in from a fresh IP with the correct password
	if w := postLogin(t, sb, "203.0.113.9:1234", "alice", "pw-alice"); w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (username must not lock out)", w.Code)
	}
}

func TestLoginLimiterUnit(t *testing.T) {
	l := newLoginLimiter()

	if err := l.check("1.2.3.4"); err != nil {
		t.Fatalf("fresh check: %v", err)
	}
	for range loginMaxIpFailures - 1 {
		l.recordFailure("1.2.3.4")
	}
	if err := l.check("1.2.3.4"); err != nil {
		t.Fatalf("below threshold: %v", err)
	}
	l.recordFailure("1.2.3.4") // threshold reached
	if err := l.check("1.2.3.4"); err == nil {
		t.Fatal("expected lockout after threshold")
	}
	if err := l.check("5.6.7.8"); err != nil {
		t.Fatalf("other IP should be unaffected: %v", err)
	}
}

func TestLoginLimiterLockoutExpiry(t *testing.T) {
	now := time.Now()
	l := newLoginLimiter()
	l.now = func() time.Time { return now }

	for range loginMaxIpFailures {
		l.recordFailure("1.2.3.4")
	}
	if err := l.check("1.2.3.4"); err == nil {
		t.Fatal("expected lockout at threshold")
	}
	if got := l.retryAfter("1.2.3.4"); got != loginLockout {
		t.Fatalf("retryAfter right after lock = %v, want %v", got, loginLockout)
	}

	now = now.Add(loginLockout - time.Minute)
	if got := l.retryAfter("1.2.3.4"); got != time.Minute {
		t.Fatalf("retryAfter midway = %v, want %v", got, time.Minute)
	}

	now = now.Add(time.Minute) // lockout ends exactly loginLockout after the breach
	if err := l.check("1.2.3.4"); err != nil {
		t.Fatalf("lockout should expire: %v", err)
	}
}

func TestLoginLimiterSweep(t *testing.T) {
	now := time.Now()
	l := newLoginLimiter()
	l.now = func() time.Time { return now }

	l.recordFailure("1.2.3.4")
	l.recordFailure("5.6.7.8")

	// 1.2.3.4 has cooled off; 5.6.7.8 is still active
	now = now.Add(loginFailureWindow + time.Second)
	l.recordFailure("5.6.7.8")
	l.recordFailure("9.9.9.9")

	if _, ok := l.remoteAddrs["1.2.3.4"]; ok {
		t.Fatal("cooled-off entry should be swept")
	}
	if _, ok := l.remoteAddrs["5.6.7.8"]; !ok {
		t.Fatal("active entry should be kept")
	}
	if _, ok := l.remoteAddrs["9.9.9.9"]; !ok {
		t.Fatal("fresh entry should be kept")
	}
}

func TestLoginLimiterCap(t *testing.T) {
	l := newLoginLimiter()
	for i := range loginMaxTrackedIPs * 2 {
		l.recordFailure(fmt.Sprintf("10.%d.%d.1", i/256, i%256))
	}
	if got := len(l.remoteAddrs); got != loginMaxTrackedIPs {
		t.Fatalf("map size = %d, want %d", got, loginMaxTrackedIPs)
	}
}

func TestClientRemoteAddr(t *testing.T) {
	sb, _ := newTestBouncer(t)

	req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	req.RemoteAddr = "192.0.2.1:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")

	// default (no remoteAddrFunc): the connection address, XFF ignored
	if got := sb.clientRemoteAddr(req); got != "192.0.2.1" {
		t.Fatalf("default: got %q, want 192.0.2.1", got)
	}

	// a supplied func decides the address
	sb.remoteAddrFunc = func(r *http.Request) string { return "198.51.100.7" }
	if got := sb.clientRemoteAddr(req); got != "198.51.100.7" {
		t.Fatalf("func: got %q, want 198.51.100.7", got)
	}

	// an empty func result falls back to the connection address
	sb.remoteAddrFunc = func(r *http.Request) string { return "" }
	if got := sb.clientRemoteAddr(req); got != "192.0.2.1" {
		t.Fatalf("empty func: got %q, want 192.0.2.1", got)
	}
}

func TestRemoteAddrFromXFF(t *testing.T) {
	// the last value is the entry the edge proxy appended; earlier entries
	// are client-controlled
	r := httptest.NewRequest(http.MethodPost, "/x", nil)
	r.Header.Set("X-Forwarded-For", "203.0.113.1, 198.51.100.2")
	if got := RemoteAddrFromXFF(r); got != "198.51.100.2" {
		t.Fatalf("chain: got %q, want 198.51.100.2", got)
	}

	r = httptest.NewRequest(http.MethodPost, "/x", nil)
	r.Header.Set("X-Forwarded-For", "203.0.113.5")
	if got := RemoteAddrFromXFF(r); got != "203.0.113.5" {
		t.Fatalf("single: got %q, want 203.0.113.5", got)
	}

	r = httptest.NewRequest(http.MethodPost, "/x", nil)
	if got := RemoteAddrFromXFF(r); got != "" {
		t.Fatalf("missing: got %q, want empty", got)
	}
}

func TestBouncerOptions(t *testing.T) {
	author, err := New(t.TempDir(), BcryptCost(4))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { author.Close() })

	sb, err := NewSessionBouncer(author, LoginPath("/signin"), InsecureCookies(true), RemoteAddrFunc(RemoteAddrFromXFF))
	if err != nil {
		t.Fatalf("NewSessionBouncer: %v", err)
	}
	if sb.loginPath != "/signin" {
		t.Errorf("loginPath = %q, want /signin", sb.loginPath)
	}
	if !sb.insecureCookies {
		t.Error("insecureCookies should be set")
	}
	if sb.remoteAddrFunc == nil {
		t.Error("remoteAddrFunc should be set")
	}

	def, err := NewSessionBouncer(author)
	if err != nil {
		t.Fatalf("NewSessionBouncer with defaults: %v", err)
	}
	if def.loginPath != defaultLoginPath {
		t.Errorf("default loginPath = %q, want %q", def.loginPath, defaultLoginPath)
	}
	if def.remoteAddrFunc != nil {
		t.Error("default remoteAddrFunc should be nil")
	}
	if def.insecureCookies {
		t.Error("default insecureCookies should be off")
	}

	custom := slog.New(slog.NewTextHandler(io.Discard, nil))
	sbLog, err := NewSessionBouncer(author, Logger(custom))
	if err != nil {
		t.Fatalf("NewSessionBouncer with Logger: %v", err)
	}
	if sbLog.logger != custom {
		t.Error("Logger should route to the supplied logger")
	}

	sbNil, err := NewSessionBouncer(author, Logger(nil))
	if err != nil {
		t.Fatalf("NewSessionBouncer with nil Logger: %v", err)
	}
	if sbNil.logger != slog.Default() {
		t.Error("Logger(nil) should keep the default")
	}
}

func TestLoginLimiterEvictionKeepsLocked(t *testing.T) {
	l := newLoginLimiter()

	for range loginMaxIpFailures {
		l.recordFailure("1.2.3.4")
	}
	if err := l.check("1.2.3.4"); err == nil {
		t.Fatal("expected lockout after threshold")
	}

	// flood newer distinct entries past the cap: the locked entry has the
	// oldest lastSeen and must survive eviction
	for i := range loginMaxTrackedIPs + 1 {
		l.recordFailure(fmt.Sprintf("10.%d.%d.1", i/256, i%256))
	}
	if err := l.check("1.2.3.4"); err == nil {
		t.Fatal("locked entry evicted by a newer flood: lock lost")
	}
}

func TestLoginXFFSpoofIgnoredByDefault(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	// one connection address with a different spoofed XFF per request: the
	// default keys on the connection address, so failures still accumulate
	post := func(xff string) *httptest.ResponseRecorder {
		form := url.Values{UsernameParam: {"alice"}, PasswordParam: {"wrong"}}
		r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "192.0.2.9:1234"
		r.Header.Set("X-Forwarded-For", xff)
		w := httptest.NewRecorder()
		sb.PostApiUsernamePassword(w, r)
		return w
	}

	for i := range loginMaxIpFailures {
		if w := post(fmt.Sprintf("203.0.113.%d", i+1)); w.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: status = %d, want 401", i, w.Code)
		}
	}
	if w := post("203.0.113.99"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 (spoofed XFF must not escape the lockout)", w.Code)
	}
}

func TestLoginPathEmptyRejected(t *testing.T) {
	author, err := New(t.TempDir(), BcryptCost(4))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { author.Close() })

	if _, err := NewSessionBouncer(author, LoginPath("")); err == nil {
		t.Fatal("expected error for empty login path")
	}
}
