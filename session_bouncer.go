package author

import (
	"encoding/json/v2"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	applicationJsonContentType = "application/json"
	// CookieKeySession is the session cookie name.
	CookieKeySession = "Session"
	defaultLoginPath = "/login"
)

const (
	// UsernameParam is the login form field for the username.
	UsernameParam = "username"
	// PasswordParam is the login form field for the password.
	PasswordParam = "password"

	// maxLoginBodyBytes caps the login body: the urlencoded form of the
	// longest valid credentials. Usernames need no percent-encoding
	// (restricted charset); passwords may expand to 3 bytes per byte.
	maxLoginBodyBytes = len(UsernameParam+"=") + maxUsernameLength + len("&"+PasswordParam+"=") + 3*maxPasswordBytes
)

// crossOriginProtection guards browser POSTs against cross-site requests (CSRF).
var crossOriginProtection = &http.CrossOriginProtection{}

// SessionTokenExpires is a session token with its expiry, served as JSON by
// the API login and session endpoints.
type SessionTokenExpires struct {
	Token      string    `json:"token"`
	ExpiresUtc time.Time `json:"expires-utc"`
}

// SessionBouncer guards HTTP handlers with cookie or bearer sessions and
// serves the login, logout and session endpoints over an Authenticator.
type SessionBouncer struct {
	author          *Authenticator
	loginPath       string
	insecureCookies bool
	remoteAddrFunc  func(*http.Request) string
	loginLimiter    *loginLimiter // per-IP failed-login lockout
	logger          *slog.Logger
}

// BouncerOption configures a SessionBouncer; NewSessionBouncer pre-sets the
// defaults and each option overrides one setting.
type BouncerOption func(*SessionBouncer)

// LoginPath sets where unauthenticated browser requests redirect (default
// "/login").
func LoginPath(path string) BouncerOption {
	return func(sb *SessionBouncer) { sb.loginPath = path }
}

// InsecureCookies drops the Secure cookie attribute (default off) for local
// development over plain HTTP.
func InsecureCookies(insecure bool) BouncerOption {
	return func(sb *SessionBouncer) { sb.insecureCookies = insecure }
}

// RemoteAddrFunc supplies the rate-limit client address; the returned string
// must be a parseable IP — unparseable values key the limiter as-is. Behind a
// proxy it must come from a header the proxy controls (RemoteAddrFromXFF).
// Default: the connection address.
func RemoteAddrFunc(f func(*http.Request) string) BouncerOption {
	return func(sb *SessionBouncer) { sb.remoteAddrFunc = f }
}

// RemoteAddrFromXFF returns the canonicalized last X-Forwarded-For value (the
// entry the edge proxy appended), or "" if missing or invalid — the caller
// falls back to the connection address. Assumes one appending proxy: behind two
// (CDN then Caddy) the last entry is the CDN's, shared by every client.
func RemoteAddrFromXFF(r *http.Request) string {
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return ""
	}
	addrs := strings.Split(xff, ",")
	addr, err := netip.ParseAddr(strings.TrimSpace(addrs[len(addrs)-1]))
	if err != nil {
		return ""
	}
	return addr.String()
}

// Logger routes the bouncer's logs to l (default slog.Default); a nil l
// keeps the default.
func Logger(l *slog.Logger) BouncerOption {
	return func(sb *SessionBouncer) {
		if l != nil {
			sb.logger = l
		}
	}
}

// NewSessionBouncer consumes an Authenticator the caller owns and closes:
// the bouncer never touches the filesystem itself.
func NewSessionBouncer(author *Authenticator, opts ...BouncerOption) (*SessionBouncer, error) {

	if author == nil {
		return nil, errors.New("author: authenticator is required")
	}

	sb := &SessionBouncer{
		author:       author,
		loginPath:    defaultLoginPath,
		loginLimiter: newLoginLimiter(),
		logger:       slog.Default(),
	}
	for _, opt := range opts {
		opt(sb)
	}

	if sb.loginPath == "" {
		return nil, errors.New("author: login path is required")
	}

	return sb, nil
}

// MustHaveUsers returns ErrNoUsers when no users exist.
func (sb *SessionBouncer) MustHaveUsers() error {
	return sb.author.MustHaveUsers()
}

// tokenSource extracts a session token from a request.
type tokenSource func(r *http.Request) (string, error)

func cookieToken(r *http.Request) (string, error) {

	cookies, err := r.Cookie(CookieKeySession)
	if err != nil || cookies.Value == "" {
		return "", ErrSessionNotValid
	}
	return cookies.Value, nil
}

func bearerToken(r *http.Request) (string, error) {
	if abt := r.Header.Get("Authorization"); strings.HasPrefix(abt, "Bearer ") {
		if token := strings.TrimSpace(strings.TrimPrefix(abt, "Bearer ")); token != "" {
			return token, nil
		}
	}
	return "", ErrSessionNotValid
}

// sessionCookie builds the session cookie with the shared attributes: path,
// Secure, HttpOnly and SameSite. Value and expiry are the caller's; the
// returned cookie is adjustable for call-site variations.
func (sb *SessionBouncer) sessionCookie(value string, expires time.Time) *http.Cookie {
	return &http.Cookie{
		Name:     CookieKeySession,
		Value:    value,
		Expires:  expires,
		Path:     "/",
		Secure:   !sb.insecureCookies,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// loginRedirectResponse sends unauthenticated browser requests to the login
// path.
func (sb *SessionBouncer) loginRedirectResponse(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, sb.loginPath, http.StatusFound)
}

// unauthorizedResponse answers unauthenticated API requests with 401 +
// WWW-Authenticate (RFC 6750).
func (sb *SessionBouncer) unauthorizedResponse(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="author"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// retryAfterValue renders the Retry-After header value: whole seconds,
// ceiling, at least 1.
func (sb *SessionBouncer) retryAfterValue(r *http.Request) string {
	remaining := sb.loginLimiter.retryAfter(sb.clientRemoteAddr(r))
	return strconv.Itoa(max(1, int(math.Ceil(remaining.Seconds()))))
}

// AuthCookie guards next with cookie-based sessions. Unauthenticated requests
// redirect to the login path. requireRoles restricts access to sessions whose
// role is one of the listed roles: AuthCookie(next) accepts any valid
// session, AuthCookie(next, RoleElevated) requires the elevated role.
func (sb *SessionBouncer) AuthCookie(next http.Handler, requireRoles ...Role) http.Handler {
	return sb.guard(cookieToken, sb.loginRedirectResponse, next, requireRoles)
}

// AuthBearer guards next with bearer-token sessions. Unauthenticated requests
// get 401 + WWW-Authenticate (RFC 6750). requireRoles restricts access as in
// AuthCookie.
func (sb *SessionBouncer) AuthBearer(next http.Handler, requireRoles ...Role) http.Handler {
	return sb.guard(bearerToken, sb.unauthorizedResponse, next, requireRoles)
}

// guard is the single request-time authorization path: extract the token,
// run the role check, and answer failures. deny responds to unauthenticated
// requests in the scheme's own idiom and is supplied by the caller, keeping
// guard free of scheme-specific behavior; role and store failures are
// scheme-agnostic.
func (sb *SessionBouncer) guard(source tokenSource, deny func(http.ResponseWriter, *http.Request), next http.Handler, requireRoles []Role) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		sessionToken, err := source(r)
		if err == nil {
			err = sb.author.MustHaveRoles(sessionToken, requireRoles...)
		}

		switch {
		case err == nil:
			next.ServeHTTP(w, r)

		case errors.Is(err, ErrSessionNotValid), errors.Is(err, ErrSessionExpired):
			deny(w, r)

		case errors.Is(err, ErrRoleNotSatisfied):
			sb.logger.Debug("author: required role not granted",
				"path", r.URL.Path,
				"method", r.Method,
			)
			http.Error(w, "forbidden", http.StatusForbidden)

		default:
			// store or unexpected errors: generic body, real error logged
			sb.logger.Error("author: authorization error",
				"path", r.URL.Path,
				"method", r.Method,
				"err", err,
			)
			http.Error(w, "internal server error", http.StatusInternalServerError)
		}
	})
}

// PostUaUsernamePassword authenticates a browser (user-agent) login: POST
// only, CSRF-checked, sets the session cookie and redirects.
func (sb *SessionBouncer) PostUaUsernamePassword(w http.ResponseWriter, r *http.Request) {

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := crossOriginProtection.Check(r); err != nil {
		sb.logger.Debug("author: cross-origin login rejected", "err", err)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	ste, err := sb.authUsernamePassword(r)

	switch {
	case err == nil:
		http.SetCookie(w, sb.sessionCookie(ste.Token, ste.ExpiresUtc))
		http.Redirect(w, r, "/", http.StatusSeeOther)

	case errors.Is(err, ErrTooManyAttempts):
		sb.logger.Debug("author: login rate limited",
			"remote", r.RemoteAddr,
		)
		w.Header().Set("Retry-After", sb.retryAfterValue(r))
		http.Error(w, "too many attempts", http.StatusTooManyRequests)

	case errors.Is(err, ErrUsernamePasswordMissing), errors.Is(err, ErrUsernamePasswordMismatch):
		sb.logger.Debug("author: failed login",
			"remote", r.RemoteAddr,
		)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)

	default:
		sb.logger.Error("author: login error", "err", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}

// PostApiUsernamePassword authenticates an API login: POST only, returns the
// session token as JSON.
func (sb *SessionBouncer) PostApiUsernamePassword(w http.ResponseWriter, r *http.Request) {

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ste, err := sb.authUsernamePassword(r)

	switch {
	case err == nil:
		w.Header().Set("Content-Type", applicationJsonContentType)
		w.Header().Set("Cache-Control", "no-store")
		if err = json.MarshalWrite(w, ste); err != nil {
			sb.logger.Debug("author: encoding session token", "err", err)
		}

	case errors.Is(err, ErrTooManyAttempts):
		sb.logger.Debug("author: api login rate limited",
			"remote", r.RemoteAddr,
		)
		w.Header().Set("Retry-After", sb.retryAfterValue(r))
		http.Error(w, "too many attempts", http.StatusTooManyRequests)

	case errors.Is(err, ErrUsernamePasswordMissing), errors.Is(err, ErrUsernamePasswordMismatch):
		sb.logger.Debug("author: failed api login",
			"remote", r.RemoteAddr,
		)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)

	default:
		sb.logger.Error("author: login error", "err", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}

// authUsernamePassword reads credentials from the POST form only: GET
// logins would leak credentials into access logs, history and Referer.
func (sb *SessionBouncer) authUsernamePassword(r *http.Request) (*SessionTokenExpires, error) {

	r.Body = http.MaxBytesReader(nil, r.Body, int64(maxLoginBodyBytes))

	if err := r.ParseForm(); err != nil {
		return nil, err
	}

	username := r.PostFormValue(UsernameParam)
	password := r.PostFormValue(PasswordParam)
	if username == "" || password == "" {
		return nil, ErrUsernamePasswordMissing
	}

	ip := sb.clientRemoteAddr(r)
	if err := sb.loginLimiter.check(ip); err != nil {
		return nil, err
	}

	sessionToken, err := sb.author.CreateSession(username, password)
	if err != nil {
		if errors.Is(err, ErrUsernamePasswordMismatch) {
			sb.loginLimiter.recordFailure(ip)
		}
		return nil, err
	}

	sessionExpires, err := sb.author.SessionExpiresUtc(sessionToken)
	if err != nil {
		return nil, err
	}

	return &SessionTokenExpires{
		Token:      sessionToken,
		ExpiresUtc: sessionExpires,
	}, nil
}

// AuthApiSession reports the bearer session's expiry: 200 + JSON when valid,
// 401 + WWW-Authenticate otherwise.
func (sb *SessionBouncer) AuthApiSession(w http.ResponseWriter, r *http.Request) {

	sessionToken, err := bearerToken(r)

	if err != nil {
		sb.unauthorizedResponse(w, r)
		return
	}

	if err = sb.author.AuthenticateSession(sessionToken); err != nil {
		if errors.Is(err, ErrSessionNotValid) || errors.Is(err, ErrSessionExpired) {
			sb.unauthorizedResponse(w, r)
			return
		}
		sb.logger.Error("author: session error", "err", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	sessionExpires, err := sb.author.SessionExpiresUtc(sessionToken)
	if err != nil {
		sb.logger.Error("author: session expiry error", "err", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", applicationJsonContentType)
	w.Header().Set("Cache-Control", "no-store")
	if err = json.MarshalWrite(w, &SessionTokenExpires{
		Token:      sessionToken,
		ExpiresUtc: sessionExpires,
	}); err != nil {
		sb.logger.Debug("author: encoding session token", "err", err)
	}
}

// DeauthCookieSession cuts the cookie session, clears the cookie and
// redirects with 303 (a POST logout must not re-POST on redirect). It is
// POST-only and cross-origin checked, so a cross-site request cannot log out.
func (sb *SessionBouncer) DeauthCookieSession(w http.ResponseWriter, r *http.Request) {

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := crossOriginProtection.Check(r); err != nil {
		sb.logger.Debug("author: cross-origin logout rejected", "err", err)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	if sessionToken, err := cookieToken(r); err == nil {
		if err = sb.author.CutSession(sessionToken); err != nil {
			// the session lives: logout must not report success
			sb.logger.Warn("author: cut session failed", "err", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	// clear the cookie: expired, same path/attributes as on set
	cookie := sb.sessionCookie("", time.Unix(0, 0).UTC())
	cookie.MaxAge = -1

	http.SetCookie(w, cookie)

	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// DeauthSessionBearer cuts the bearer session and answers 204: an API must
// not get a redirect.
func (sb *SessionBouncer) DeauthSessionBearer(w http.ResponseWriter, r *http.Request) {

	if sessionToken, err := bearerToken(r); err == nil {
		if err = sb.author.CutSession(sessionToken); err != nil {
			// the session lives: logout must not report success
			sb.logger.Warn("author: cut session failed", "err", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// GetCookieRole returns the role of the request's cookie session.
func (sb *SessionBouncer) GetCookieRole(r *http.Request) (Role, error) {

	sessionToken, err := cookieToken(r)
	if err != nil {
		return "", err
	}

	return sb.author.GetSessionRole(sessionToken)
}

// GetBearerRole returns the role of the request's bearer session.
func (sb *SessionBouncer) GetBearerRole(r *http.Request) (Role, error) {

	sessionToken, err := bearerToken(r)
	if err != nil {
		return "", err
	}

	return sb.author.GetSessionRole(sessionToken)
}
