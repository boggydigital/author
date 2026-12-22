package author

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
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
	if got := w.Header().Get("Retry-After"); got == "" {
		t.Error("missing Retry-After on 429")
	}
}

func TestLoginRateLimitSuccessResets(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	for range loginMaxIpFailures - 1 {
		postLogin(t, sb, "192.0.2.2:1234", "alice", "wrong")
	}
	if w := postLogin(t, sb, "192.0.2.2:1234", "alice", "pw-alice"); w.Code != http.StatusOK {
		t.Fatalf("success after %d failures: status = %d, want 200", loginMaxIpFailures-1, w.Code)
	}
	// history reset: another full threshold still fits before lockout
	for range loginMaxIpFailures - 1 {
		w := postLogin(t, sb, "192.0.2.2:1234", "alice", "wrong")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401 (history should have been reset)", w.Code)
		}
	}
}

func TestLoginRateLimitIPsIndependent(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	for range loginMaxIpFailures {
		postLogin(t, sb, "192.0.2.3:1234", "alice", "wrong")
	}
	// a different IP is unaffected (username side stays under its threshold)
	if w := postLogin(t, sb, "192.0.2.4:1234", "alice", "pw-alice"); w.Code != http.StatusOK {
		t.Fatalf("other IP blocked: status = %d, want 200", w.Code)
	}
}

func TestLoginRateLimitPerUsername(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	for i := range loginMaxUserFailures {
		remote := fmt.Sprintf("198.51.100.%d:1234", i%9+1)
		w := postLogin(t, sb, remote, "alice", "wrong")
		if w.Code != http.StatusUnauthorized && w.Code != http.StatusTooManyRequests {
			t.Fatalf("failure %d: status = %d, want 401 or 429", i+1, w.Code)
		}
	}
	// username is locked: even a fresh IP with the correct password is blocked
	if w := postLogin(t, sb, "203.0.113.9:1234", "alice", "pw-alice"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 for locked username", w.Code)
	}
	// another user is unaffected
	makeUser(t, a, "bob", "pw-bob", RoleStandard)
	if w := postLogin(t, sb, "203.0.113.9:1234", "bob", "pw-bob"); w.Code != http.StatusOK {
		t.Fatalf("other user blocked: status = %d, want 200", w.Code)
	}
}

func TestLoginLimiterUnit(t *testing.T) {
	l := newLoginLimiter()

	if err := l.check("1.2.3.4", "alice"); err != nil {
		t.Fatalf("fresh check: %v", err)
	}
	for range loginMaxIpFailures - 1 {
		l.recordFailure("1.2.3.4", "alice")
	}
	if err := l.check("1.2.3.4", "alice"); err != nil {
		t.Fatalf("below threshold: %v", err)
	}
	l.recordFailure("1.2.3.4", "alice") // threshold reached
	if err := l.check("1.2.3.4", "alice"); err == nil {
		t.Fatal("expected lockout after threshold")
	}
	if err := l.check("5.6.7.8", "alice"); err != nil {
		t.Fatalf("other IP should be unaffected: %v", err)
	}
	l.recordSuccess("1.2.3.4", "alice")
	if err := l.check("1.2.3.4", "alice"); err != nil {
		t.Fatalf("success should clear lockout: %v", err)
	}
}
