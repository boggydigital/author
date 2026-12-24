package author

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func newTestBouncer(t *testing.T) (*SessionBouncer, *Authenticator) {
	t.Helper()
	dir := t.TempDir()
	author, err := New(dir, BcryptCost(4))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { author.Close() })
	sb, err := NewSessionBouncer(author, LoginPath("/auth/login"))
	if err != nil {
		t.Fatalf("NewSessionBouncer: %v", err)
	}
	return sb, author
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

func TestNewSessionBouncerRequiresAuthor(t *testing.T) {
	if _, err := NewSessionBouncer(nil); err == nil {
		t.Fatal("expected error for nil authenticator")
	}
}

func TestGuardStatusCodes(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)
	makeUser(t, a, "root", "pw-root", RoleElevated)

	standardToken, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	elevatedToken, err := a.CreateSession("root", "pw-root")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	tests := []struct {
		name         string
		scheme       string // "cookie" or "bearer"
		requireRoles []Role
		token        string // "" = no token
		wantStatus   int
		wantHeader   map[string]string
	}{
		{"cookie no token", "cookie", nil, "", http.StatusFound, nil},
		{"cookie invalid token", "cookie", nil, "bogus", http.StatusFound, nil},
		{"cookie valid", "cookie", nil, standardToken, http.StatusOK, nil},
		{"cookie role required", "cookie", []Role{RoleElevated}, standardToken, http.StatusForbidden, nil},
		{"cookie role granted", "cookie", []Role{RoleElevated}, elevatedToken, http.StatusOK, nil},
		{"bearer no token", "bearer", nil, "", http.StatusUnauthorized,
			map[string]string{"WWW-Authenticate": `Bearer realm="author"`}},
		{"bearer invalid token", "bearer", nil, "bogus", http.StatusUnauthorized,
			map[string]string{"WWW-Authenticate": `Bearer realm="author"`}},
		{"bearer valid", "bearer", nil, standardToken, http.StatusOK, nil},
		{"bearer role required", "bearer", []Role{RoleElevated}, standardToken, http.StatusForbidden, nil},
		{"bearer role granted", "bearer", []Role{RoleElevated}, elevatedToken, http.StatusOK, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var h http.Handler
			switch tt.scheme {
			case "cookie":
				h = sb.AuthCookie(okHandler(), tt.requireRoles...)
			case "bearer":
				h = sb.AuthBearer(okHandler(), tt.requireRoles...)
			}

			r := httptest.NewRequest(http.MethodGet, "/protected", nil)
			if tt.token != "" {
				if tt.scheme == "cookie" {
					r.AddCookie(&http.Cookie{Name: CookieKeySession, Value: tt.token})
				} else {
					r.Header.Set("Authorization", "Bearer "+tt.token)
				}
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)

			if w.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, tt.wantStatus, w.Body.String())
			}
			for k, want := range tt.wantHeader {
				if got := w.Header().Get(k); got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
			if tt.scheme == "cookie" && tt.wantStatus == http.StatusFound {
				if loc := w.Header().Get("Location"); loc != sb.loginPath {
					t.Errorf("Location = %q, want %q", loc, sb.loginPath)
				}
			}
		})
	}
}

func TestGuardStoreErrorIs500(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	// break the store under the guard
	if err = a.sessionStore.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/protected", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	sb.AuthBearer(okHandler()).ServeHTTP(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 (body %q)", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "kevlar") {
		t.Errorf("store internals leaked to client: %q", w.Body.String())
	}
}

func TestLoginPOSTOnly(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	for _, handler := range []http.HandlerFunc{sb.PostUaUsernamePassword, sb.PostApiUsernamePassword} {
		r := httptest.NewRequest(http.MethodGet, "/auth/login?username=alice&password=pw-alice", nil)
		w := httptest.NewRecorder()
		handler(w, r)
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET login: status = %d, want 405", w.Code)
		}
	}
}

func TestLoginIgnoresQueryCredentials(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	r := httptest.NewRequest(http.MethodPost, "/auth/login?username=alice&password=pw-alice", nil)
	w := httptest.NewRecorder()
	sb.PostApiUsernamePassword(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (query credentials must not authenticate)", w.Code)
	}
}

func TestLoginMalformedUsername401(t *testing.T) {

	sb, _ := newTestBouncer(t)

	// a username kevlar can't store used to surface its raw key error and
	// 500; it must 401 as bad credentials like any other failed login
	form := url.Values{UsernameParam: {"inv@lid!"}, PasswordParam: {"pw"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	sb.PostUaUsernamePassword(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

func TestBrowserLoginCookieAttributes(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	form := url.Values{UsernameParam: {"alice"}, PasswordParam: {"pw-alice"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	sb.PostUaUsernamePassword(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", w.Code)
	}

	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != CookieKeySession {
		t.Fatalf("expected one session cookie, got %+v", cookies)
	}
	c := cookies[0]
	if c.Path != "/" {
		t.Errorf("Path = %q, want /", c.Path)
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Errorf("SameSite = %v, want Lax", c.SameSite)
	}
	if !c.HttpOnly {
		t.Error("HttpOnly not set")
	}
	if !c.Secure {
		t.Error("Secure not set (insecureCookies=false)")
	}
	if c.Value == "" {
		t.Error("empty cookie value")
	}
}

func TestApiLoginNoStore(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	form := url.Values{UsernameParam: {"alice"}, PasswordParam: {"pw-alice"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	sb.PostApiUsernamePassword(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := w.Header().Get("Content-Type"); got != applicationJsonContentType {
		t.Errorf("Content-Type = %q", got)
	}
	if !strings.Contains(w.Body.String(), `"token"`) {
		t.Errorf("body lacks token: %q", w.Body.String())
	}
}

func TestLogoutCookieClearsAndRedirects(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	r.AddCookie(&http.Cookie{Name: CookieKeySession, Value: token})
	w := httptest.NewRecorder()
	sb.DeauthCookieSession(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", w.Code)
	}
	if err = a.AuthenticateSession(token); err == nil {
		t.Error("session still valid after logout")
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected clearing cookie, got %+v", cookies)
	}
	if cookies[0].MaxAge != -1 && cookies[0].Expires.IsZero() {
		t.Errorf("clearing cookie not expired: %+v", cookies[0])
	}
	if cookies[0].Path != "/" {
		t.Errorf("clearing cookie Path = %q, want /", cookies[0].Path)
	}
}

func TestLogoutCookiePOSTOnly(t *testing.T) {
	sb, _ := newTestBouncer(t)

	r := httptest.NewRequest(http.MethodGet, "/auth/logout", nil)
	w := httptest.NewRecorder()
	sb.DeauthCookieSession(w, r)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405 for GET logout", w.Code)
	}
}

func TestLogoutCookieCSRFRejected(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	r.AddCookie(&http.Cookie{Name: CookieKeySession, Value: token})
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	sb.DeauthCookieSession(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for cross-origin logout", w.Code)
	}
	// a rejected cross-origin logout must not cut the session
	if err := a.AuthenticateSession(token); err != nil {
		t.Errorf("session cut by cross-origin logout: %v", err)
	}
}

func TestLogoutBearer204(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	sb.DeauthSessionBearer(w, r)

	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "" {
		t.Errorf("Location set on API logout: %q", loc)
	}
	if err = a.AuthenticateSession(token); err == nil {
		t.Error("session still valid after logout")
	}
}

func TestBrowserLoginCSRFRejected(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	form := url.Values{UsernameParam: {"alice"}, PasswordParam: {"pw-alice"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	sb.PostUaUsernamePassword(w, r)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for cross-origin POST", w.Code)
	}
}

func TestAuthApiSession(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	sb.AuthApiSession(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	r = httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	r.Header.Set("Authorization", "Bearer bogus")
	w = httptest.NewRecorder()
	sb.AuthApiSession(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if got := w.Header().Get("WWW-Authenticate"); got == "" {
		t.Error("missing WWW-Authenticate on 401")
	}
}

func TestGetRole(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleElevated)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/whoami", nil)
	r.AddCookie(&http.Cookie{Name: CookieKeySession, Value: token})
	role, err := sb.GetCookieRole(r)
	if err != nil {
		t.Fatalf("GetCookieRole: %v", err)
	}
	if role != RoleElevated {
		t.Fatalf("cookie role = %v, want elevated", role)
	}

	r = httptest.NewRequest(http.MethodGet, "/whoami", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	role, err = sb.GetBearerRole(r)
	if err != nil {
		t.Fatalf("GetBearerRole: %v", err)
	}
	if role != RoleElevated {
		t.Fatalf("bearer role = %v, want elevated", role)
	}
}

func TestMustHaveUsers(t *testing.T) {
	sb, a := newTestBouncer(t)

	if err := sb.MustHaveUsers(); !errors.Is(err, ErrNoUsers) {
		t.Fatalf("empty store: bouncer MustHaveUsers = %v, want ErrNoUsers", err)
	}
	if err := a.MustHaveUsers(); !errors.Is(err, ErrNoUsers) {
		t.Fatalf("empty store: Authenticator.MustHaveUsers = %v, want ErrNoUsers", err)
	}

	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	if err := sb.MustHaveUsers(); err != nil {
		t.Errorf("with user: bouncer MustHaveUsers = %v, want nil", err)
	}
	if err := a.MustHaveUsers(); err != nil {
		t.Errorf("with user: Authenticator.MustHaveUsers = %v, want nil", err)
	}
}

func TestAuthApiSessionStoreError500(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// a closed store makes session validation fail with a store error, which
	// must surface as 500, not as unauthenticated
	if err := a.sessionStore.Close(); err != nil {
		t.Fatalf("close session store: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	sb.AuthApiSession(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
}

func TestDeauthCookieSessionCutFailure500(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// a cut that fails must not report success: 500, not the 303 redirect
	if err := a.sessionStore.Close(); err != nil {
		t.Fatalf("close session store: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	r.AddCookie(&http.Cookie{Name: CookieKeySession, Value: token})
	w := httptest.NewRecorder()
	sb.DeauthCookieSession(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
}

func TestDeauthSessionBearerCutFailure500(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	if err := a.sessionStore.Close(); err != nil {
		t.Fatalf("close session store: %v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	sb.DeauthSessionBearer(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
}

func TestAuthApiSessionNoBearerHeader(t *testing.T) {
	sb, _ := newTestBouncer(t)
	r := httptest.NewRequest(http.MethodGet, "/auth/session", nil)
	w := httptest.NewRecorder()
	sb.AuthApiSession(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

func TestGetCookieRoleNoCookie(t *testing.T) {
	sb, _ := newTestBouncer(t)
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	role, err := sb.GetCookieRole(r)
	if !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("GetCookieRole(no cookie) = %v, want ErrSessionNotValid", err)
	}
	if role != "" {
		t.Errorf("role = %q, want empty", role)
	}
}

func TestGetBearerRoleNoBearer(t *testing.T) {
	sb, _ := newTestBouncer(t)
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	role, err := sb.GetBearerRole(r)
	if !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("GetBearerRole(no bearer) = %v, want ErrSessionNotValid", err)
	}
	if role != "" {
		t.Errorf("role = %q, want empty", role)
	}
}

func TestBrowserLoginRateLimited(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	post := func(password string) *httptest.ResponseRecorder {
		form := url.Values{UsernameParam: {"alice"}, PasswordParam: {password}}
		r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "192.0.2.5:1234"
		w := httptest.NewRecorder()
		sb.PostUaUsernamePassword(w, r)
		return w
	}

	for range loginMaxIpFailures {
		post("wrong")
	}
	w := post("wrong")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", w.Code)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Error("missing Retry-After on 429")
	}
}

func TestBrowserLoginStoreError500(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	// a closed user store makes session creation fail with a store error,
	// which is unclassified and must surface as 500, not as 401
	if err := a.userStore.Close(); err != nil {
		t.Fatalf("close user store: %v", err)
	}

	form := url.Values{UsernameParam: {"alice"}, PasswordParam: {"pw-alice"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	sb.PostUaUsernamePassword(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
}

func TestApiLoginStoreError500(t *testing.T) {
	sb, a := newTestBouncer(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)
	if err := a.userStore.Close(); err != nil {
		t.Fatalf("close user store: %v", err)
	}

	form := url.Values{UsernameParam: {"alice"}, PasswordParam: {"pw-alice"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	sb.PostApiUsernamePassword(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
}
