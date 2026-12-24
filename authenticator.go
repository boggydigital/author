// Package author provides authentication and authorization for boggydigital
// services on top of kevlar, a filesystem-backed key-value store.
//
// Data model: two stores. Users maps username -> {hash, role}; sessions maps
// sha256(token) -> {username, created-utc, last-used-utc}. Separate stores
// keep the key spaces collision-free (a hex-looking username can never
// collide with a session key) and give each relation its own recovery domain.
//
// Security-relevant behaviors:
//
//   - Admin operations take no password: local access to the store is the
//     trust boundary.
//   - Unknown users burn a dummy bcrypt compare and get the same error as a
//     wrong password, killing enumeration by status code and timing.
//   - One session per login; tokens are stored hashed, never in plaintext.
//   - Revocation is complete: CutUser cuts all of the user's sessions, and a
//     session stops authenticating when its user is gone.
//   - Usernames are case-insensitive: lowercased at every entry point, so
//     case variants cannot duplicate accounts or resurrect revoked ones.
//   - Authorization is role-based: each user carries exactly one role,
//     assigned explicitly at CreateUser and moved with SetRole.
package author

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/boggydigital/kevlar"
)

// Role identifies a standard authorization role. Each user has exactly one
// role, assigned explicitly: CreateUser takes the role, SetRole moves the
// user to a role. Unknown roles are rejected.
type Role string

const (
	// RoleStandard is the standard role: ordinary access.
	RoleStandard Role = "standard"
	// RoleElevated is the elevated role: privileged access.
	RoleElevated Role = "elevated"
)

const (
	relUsersDir    = "users"
	relSessionsDir = "sessions"

	defaultSessionDuration = 365 * 24 * time.Hour
	defaultIdleTimeout     = 60 * 24 * time.Hour

	// lastUsedRefresh throttles the sliding last-used write-back.
	lastUsedRefresh = 15 * time.Minute

	// maxPasswordBytes is bcrypt's effective limit: it silently truncates
	// beyond 72 bytes, so enforce instead.
	maxPasswordBytes = 72

	// maxUsernameLength and allowedUsernameChars mirror kevlar's key
	// constraints so CreateUser can reject usernames that could never be
	// stored.
	maxUsernameLength    = 128
	allowedUsernameChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)

// Authenticator is the author store: users and sessions over kevlar with
// bcrypt password hashing and single-role authorization. Use New to
// construct; see New for the audience and concurrency contract.
type Authenticator struct {
	userStore    *kevlar.Store
	sessionStore *kevlar.Store

	sessionDuration time.Duration
	idleTimeout     time.Duration // 0 disables idle expiry
	bcryptCost      int

	// dummyHash burns comparable bcrypt time for unknown users so timing
	// and errors match a real mismatch; its random input can never match
	// a real password.
	dummyHash []byte

	// mtx makes read-modify-write sequences atomic in-process: kevlar is
	// safe for concurrent use, but check-then-write is not. One mutex is
	// fine at the scale kevlar targets.
	mtx sync.Mutex
}

// userData is the value stored per username. Role is the user's single
// role, assigned explicitly and stored exactly as given.
type userData struct {
	Hash string `json:"hash"`
	Role Role   `json:"role"`
}

// sessionData is the value stored per session (keyed by sha256 of the token).
// LastUsedUtc supports the idle timeout; zero means unset
// and falls back to CreatedUtc.
type sessionData struct {
	Username    string `json:"username"`
	CreatedUtc  int64  `json:"created-utc"`
	LastUsedUtc int64  `json:"last-used-utc,omitempty"`
}

// Option configures an authenticator at construction.
type Option func(*Authenticator)

// SessionDuration sets the absolute session lifetime (default 365 days).
func SessionDuration(d time.Duration) Option {
	return func(a *Authenticator) { a.sessionDuration = d }
}

// IdleTimeout expires sessions unused for longer than d (default 60 days).
func IdleTimeout(d time.Duration) Option {
	return func(a *Authenticator) { a.idleTimeout = d }
}

// BcryptCost sets the bcrypt cost for password hashes and the unknown-user
// dummy hash (default bcrypt.DefaultCost). With no per-account attempt limit
// (a username lockout would enable DoS), the cost is the brake on distributed
// guessing. Tests lower it to run faster.
func BcryptCost(cost int) Option {
	return func(a *Authenticator) { a.bcryptCost = cost }
}

// New opens (creating if needed) the author stores under dir.
//
// Two audiences share one type, by documented convention rather than
// interfaces: administrative operations (CreateUser, CutUser, SetRole)
// belong to a trusted local context such as a CLI on the host, while
// request-time operations (CreateSession, AuthenticateSession, the
// SessionBouncer guards) run on every HTTP request.
//
// Concurrency and single-writer policy: kevlar is safe for
// concurrent use within a process. Across processes it holds a non-blocking
// flock per mutation, so a second writer fails fast with
// kevlar.ErrStoreLocked instead of losing updates. Treat that error as "another
// author instance is writing": retry with backoff or surface it to the caller.
// Do not run the CLI and the server as separate writers to the same directory
// without handling ErrStoreLocked.
//
// A corrupt log makes New fail with kevlar.ErrRepairRequired; call Repair to
// recover the stores.
func New(dir string, opts ...Option) (*Authenticator, error) {
	return openStores(dir, kevlar.New, opts...)
}

// Repair reopens the author stores after New has failed with
// kevlar.ErrRepairRequired, recovering them from kevlar's log. It mirrors New
// and applies the same options.
func Repair(dir string, opts ...Option) (*Authenticator, error) {
	return openStores(dir, kevlar.Repair, opts...)
}

func openStores(dir string, open func(string, string) (*kevlar.Store, error), opts ...Option) (*Authenticator, error) {

	a := &Authenticator{
		sessionDuration: defaultSessionDuration,
		idleTimeout:     defaultIdleTimeout,
		bcryptCost:      bcrypt.DefaultCost,
	}
	for _, opt := range opts {
		opt(a)
	}

	// validate before touching the filesystem: an invalid cost must not
	// leave store directories behind
	if a.bcryptCost < bcrypt.MinCost || a.bcryptCost > bcrypt.MaxCost {
		return nil, fmt.Errorf("author: bcrypt cost %d outside allowed range [%d, %d]",
			a.bcryptCost, bcrypt.MinCost, bcrypt.MaxCost)
	}

	userStore, err := open(filepath.Join(dir, relUsersDir), kevlar.JsonExt)
	if err != nil {
		return nil, err
	}
	sessionStore, err := open(filepath.Join(dir, relSessionsDir), kevlar.JsonExt)
	if err != nil {
		return nil, errors.Join(err, userStore.Close())
	}

	// the dummy hash is generated at the configured cost so unknown-user
	// compares burn the same time as real ones
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, errors.Join(err, userStore.Close(), sessionStore.Close())
	}
	dummy, err := bcrypt.GenerateFromPassword(seed, a.bcryptCost)
	if err != nil {
		return nil, errors.Join(err, userStore.Close(), sessionStore.Close())
	}

	a.userStore = userStore
	a.sessionStore = sessionStore
	a.dummyHash = dummy
	return a, nil
}

// Close closes both stores, joining any errors.
func (a *Authenticator) Close() error {
	return errors.Join(a.userStore.Close(), a.sessionStore.Close())
}

// normalizeUsername lowercases a username so case variants ("Bob", "BOB")
// name one account. Filesystems may be case-insensitive, so the canonical
// form must be fixed before any store access or session write.
func normalizeUsername(username string) string {
	return strings.ToLower(username)
}

func validateUsername(username string) error {

	if len(username) == 0 || len(username) > maxUsernameLength {
		return ErrInvalidUsername
	}

	for _, c := range username {
		if !strings.ContainsRune(allowedUsernameChars, c) {
			return ErrInvalidUsername
		}
	}

	return nil
}

func validatePassword(password string) error {

	if password == "" || len(password) > maxPasswordBytes {
		return ErrInvalidPassword
	}

	return nil
}

func validateRole(role Role) error {

	if role != RoleStandard && role != RoleElevated {
		return ErrInvalidRole
	}

	return nil
}

// MaxUsernamePasswordLen returns the maximum username length and password
// length enforced by CreateUser. Two values: the http layer adds the
// username as-is but scales the password by 3 under urlencoding.
func MaxUsernamePasswordLen() (usernameLen, passwordLen int) {
	return maxUsernameLength, maxPasswordBytes
}

// MustHaveUsers returns ErrNoUsers when the user store is empty.
func (a *Authenticator) MustHaveUsers() error {

	keys, err := a.userStore.Keys()
	if err != nil {
		return err
	}

	for range keys {
		return nil
	}

	return ErrNoUsers
}

// HasUser reports whether username exists.
func (a *Authenticator) HasUser(username string) (bool, error) {

	username = normalizeUsername(username)

	return a.userStore.Has(username)
}

// CreateUser stores the user with exactly the given role: no role is added
// or implied. Changing a password is CutUser followed by CreateUser with the
// new password and role.
func (a *Authenticator) CreateUser(username, password string, role Role) error {

	username = normalizeUsername(username)

	if err := validateUsername(username); err != nil {
		return err
	}

	if err := validatePassword(password); err != nil {
		return err
	}

	if err := validateRole(role); err != nil {
		return err
	}

	a.mtx.Lock()
	defer a.mtx.Unlock()

	// kevlar's Has is case-sensitive, but the filesystem may not be: on a
	// case-insensitive volume "bob" and "Bob" name the same value file, so
	// reject any case-variant of an existing username
	keys, err := a.userStore.Keys()
	if err != nil {
		return err
	}
	for key := range keys {
		if strings.EqualFold(key, username) {
			return ErrUsernameExists
		}
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), a.bcryptCost)
	if err != nil {
		return err
	}

	if err := a.putUser(username, &userData{
		Hash: string(hashedPassword),
		Role: role,
	}); err != nil {
		return err
	}

	slog.Debug("author: create user", "username", username, "role", role)
	return nil
}

// CutUser removes the user and cuts all of the user's sessions.
func (a *Authenticator) CutUser(username string) error {

	username = normalizeUsername(username)

	a.mtx.Lock()
	defer a.mtx.Unlock()

	// sessions first, then the user: crash-safe ordering
	if err := a.cutUserSessions(username); err != nil {
		return err
	}
	if err := a.userStore.Cut(username); err != nil {
		return err
	}

	slog.Debug("author: cut user", "username", username)
	return nil
}

// SetRole moves the user to the given role, replacing any previous role.
func (a *Authenticator) SetRole(username string, role Role) error {

	username = normalizeUsername(username)

	if err := validateRole(role); err != nil {
		return err
	}

	a.mtx.Lock()
	defer a.mtx.Unlock()

	ud, err := a.getUser(username)
	if err != nil {
		return err
	}
	if ud == nil {
		return ErrUsernameNotFound
	}

	ud.Role = role
	if err := a.putUser(username, ud); err != nil {
		return err
	}

	slog.Debug("author: set role", "username", username, "role", role)
	return nil
}

// GetUserRole returns the user's current role, or ErrUsernameNotFound.
func (a *Authenticator) GetUserRole(username string) (Role, error) {

	username = normalizeUsername(username)

	ud, err := a.getUser(username)
	if err != nil {
		return "", err
	}
	if ud == nil {
		return "", ErrUsernameNotFound
	}
	return ud.Role, nil
}

// Authenticate verifies username and password against the stored hash.
// Unknown users burn a dummy bcrypt compare and return the same error as
// a wrong password, so the two are indistinguishable.
func (a *Authenticator) Authenticate(username, password string) error {

	username = normalizeUsername(username)

	ud, err := a.getUser(username)
	if err != nil {
		// a username kevlar rejects as a key can never be a stored account:
		// return the same mismatch as a wrong password, so malformed input
		// 401s like any bad credential instead of 500ing
		if errors.Is(err, kevlar.ErrKeyUnsafe) || errors.Is(err, kevlar.ErrKeyTooLong) ||
			errors.Is(err, kevlar.ErrKeyEmpty) || errors.Is(err, kevlar.ErrKeyReserved) {
			return ErrUsernamePasswordMismatch
		}
		return err
	}

	if ud == nil {
		// burn equivalent time and return the same error as a mismatch, so
		// unknown users and wrong passwords are indistinguishable
		if err := bcrypt.CompareHashAndPassword(a.dummyHash, []byte(password)); err != nil &&
			!errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return err
		}
		return ErrUsernamePasswordMismatch
	}

	if err = bcrypt.CompareHashAndPassword([]byte(ud.Hash), []byte(password)); err != nil {
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return ErrUsernamePasswordMismatch
		}
		return err
	}
	return nil
}

// CreateSession verifies credentials and issues a fresh session token;
// each login gets its own session.
func (a *Authenticator) CreateSession(username, password string) (string, error) {

	username = normalizeUsername(username)

	if err := a.Authenticate(username, password); err != nil {
		return "", err
	}

	a.mtx.Lock()
	defer a.mtx.Unlock()

	// one session per login; a single Set is the whole write, so a crash
	// cannot leave a half-written login that locks the user out
	session := rand.Text()
	now := time.Now().UTC()
	if err := a.putSession(session, &sessionData{
		Username:    username,
		CreatedUtc:  now.Unix(),
		LastUsedUtc: now.Unix(),
	}); err != nil {
		return "", err
	}

	slog.Debug("author: create session", "username", username, "key", sessionKey(session))
	return session, nil
}

// SessionExpiresUtc returns a session's effective expiry: the absolute
// lifetime capped by the idle timeout.
func (a *Authenticator) SessionExpiresUtc(session string) (time.Time, error) {

	sd, err := a.getSession(session)
	if err != nil {
		return time.Time{}, err
	}
	if sd == nil {
		return time.Time{}, ErrSessionNotValid
	}
	return a.sessionExpiryUtc(sd), nil
}

// sessionExpiryUtc is the effective expiry: absolute (created + duration),
// capped by the idle timeout (last use + idleTimeout) when configured.
func (a *Authenticator) sessionExpiryUtc(sd *sessionData) time.Time {

	expires := time.Unix(sd.CreatedUtc, 0).UTC().Add(a.sessionDuration)
	if a.idleTimeout > 0 {
		lastUsed := sd.LastUsedUtc
		if lastUsed == 0 {
			lastUsed = sd.CreatedUtc
		}
		if idle := time.Unix(lastUsed, 0).UTC().Add(a.idleTimeout); idle.Before(expires) {
			expires = idle
		}
	}
	return expires
}

// AuthenticateSession validates a session and slides its last-used
// timestamp. The whole read-check-write holds a.mtx so a concurrent logout
// cut cannot be undone by the last-used write, which would resurrect it.
func (a *Authenticator) AuthenticateSession(session string) error {

	a.mtx.Lock()
	defer a.mtx.Unlock()

	_, _, err := a.authenticateSession(session)
	return err
}

// authenticateSession validates a session and returns its session and user
// records; reading the user with getUser folds the existence check into the
// record fetch so GetSessionRole reuses one locked pass. Caller must hold
// a.mtx.
func (a *Authenticator) authenticateSession(session string) (*sessionData, *userData, error) {

	sd, err := a.getSession(session)
	if err != nil {
		return nil, nil, err
	}
	if sd == nil {
		return nil, nil, ErrSessionNotValid
	}

	timeNowUtc := time.Now().UTC()

	ud, err := a.getUser(sd.Username)
	if err != nil {
		return nil, nil, err
	}
	if ud == nil {
		slog.Debug("author: session user gone", "key", sessionKey(session), "username", sd.Username)
		if err = a.cutSession(session); err != nil {
			return nil, nil, err
		}
		return nil, nil, ErrSessionNotValid
	}

	expires := a.sessionExpiryUtc(sd)
	if !timeNowUtc.Before(expires) {
		slog.Debug("author: session expired",
			"key", sessionKey(session),
			"username", sd.Username,
			"expires", expires,
		)
		if err = a.cutSession(session); err != nil {
			return nil, nil, err
		}
		return nil, nil, ErrSessionExpired
	}

	// sliding last-used tracking, throttled to at most one write per
	// lastUsedRefresh per session: the idle deadline shifts by at most the
	// refresh interval, negligible against the default timeout.
	if timeNowUtc.Unix()-sd.LastUsedUtc >= int64(lastUsedRefresh.Seconds()) {
		sd.LastUsedUtc = timeNowUtc.Unix()
		// returned, not swallowed: hiding the write failure defers the error
		// to the next Set, and a session that cannot record its use would
		// silently expire mid-activity
		if err = a.putSession(session, sd); err != nil {
			return nil, nil, fmt.Errorf("author: last-used refresh: %w", err)
		}
	}

	return sd, ud, nil
}

// CutSession removes a session, invalidating its token.
func (a *Authenticator) CutSession(session string) error {

	a.mtx.Lock()
	defer a.mtx.Unlock()

	return a.cutSession(session)
}

// cutSession cuts the session record; caller must hold a.mtx.
func (a *Authenticator) cutSession(session string) error {

	key := sessionKey(session)
	if err := a.sessionStore.Cut(key); err != nil {
		return err
	}

	slog.Debug("author: cut session", "key", key)
	return nil
}

// CutUserSessions cuts every session belonging to username.
func (a *Authenticator) CutUserSessions(username string) error {

	username = normalizeUsername(username)

	a.mtx.Lock()
	defer a.mtx.Unlock()

	return a.cutUserSessions(username)
}

// cutUserSessions cuts every session belonging to username; caller must
// hold a.mtx.
func (a *Authenticator) cutUserSessions(username string) error {

	count, err := a.cutSessionsIf(func(sd *sessionData) bool {
		return sd.Username == username
	})
	if err != nil {
		return err
	}

	slog.Debug("author: cut user sessions", "username", username, "count", count)
	return nil
}

// cutSessionsIf cuts every session whose data satisfies pred and returns the
// number removed; caller must hold a.mtx.
func (a *Authenticator) cutSessionsIf(pred func(*sessionData) bool) (int, error) {

	keys, err := a.sessionStore.Keys()
	if err != nil {
		return 0, err
	}

	var count int
	for key := range keys {
		rc, err := a.sessionStore.Get(key)
		if errors.Is(err, kevlar.ErrKeyNotFound) {
			continue
		}
		if err != nil {
			return count, err
		}
		var sd sessionData
		err = json.UnmarshalRead(rc, &sd)
		rc.Close()
		if err != nil {
			return count, err
		}
		if pred(&sd) {
			if err = a.sessionStore.Cut(key); err != nil {
				return count, err
			}
			count++
		}
	}

	return count, nil
}

// purgeExpired cuts every session past its effective expiry; caller must
// hold a.mtx. It reclaims sessions abandoned before expiry that lazy
// on-access checks never reach. Orphans excluded.
func (a *Authenticator) purgeExpired() error {

	now := time.Now().UTC()
	count, err := a.cutSessionsIf(func(sd *sessionData) bool {
		return !now.Before(a.sessionExpiryUtc(sd))
	})
	if err != nil {
		return err
	}

	slog.Debug("author: purge expired sessions", "count", count)
	return nil
}

// PerformMaintenance runs the store maintenance tasks. This is hygiene, not
// correctness — expired sessions are already rejected at authentication — so
// the consuming app schedules it freely. Each task logs its own result.
func (a *Authenticator) PerformMaintenance() error {

	a.mtx.Lock()
	defer a.mtx.Unlock()

	if err := a.purgeExpired(); err != nil {
		return err
	}

	return nil
}

// GetSessionRole returns the role of a validated session. Same validity
// check as AuthenticateSession: unknown sessions return
// ErrSessionNotValid, expired ones ErrSessionExpired.
func (a *Authenticator) GetSessionRole(session string) (Role, error) {

	a.mtx.Lock()
	defer a.mtx.Unlock()

	_, ud, err := a.authenticateSession(session)
	if err != nil {
		return "", err
	}

	return ud.Role, nil
}

// MustHaveRoles returns ErrRoleNotSatisfied unless the session's role is one
// of the given roles. It runs the same validity check as
// AuthenticateSession: unknown sessions return ErrSessionNotValid, expired
// ones ErrSessionExpired. With no roles given it only validates the session.
func (a *Authenticator) MustHaveRoles(session string, roles ...Role) error {

	if len(roles) == 0 {
		return a.AuthenticateSession(session)
	}

	role, err := a.GetSessionRole(session)
	if err != nil {
		return err
	}
	if !slices.Contains(roles, role) {
		return ErrRoleNotSatisfied
	}
	return nil
}

// sessionKey derives the storage key for a session token: sha256 hex.
// Tokens are ~130 bits from crypto/rand, so plain SHA-256 suffices; the
// plaintext token never touches disk.
func sessionKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// getUser reads the user record; returns nil, nil when the user does not exist.
func (a *Authenticator) getUser(username string) (*userData, error) {

	rc, err := a.userStore.Get(username)
	if errors.Is(err, kevlar.ErrKeyNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	var ud userData
	if err = json.UnmarshalRead(rc, &ud); err != nil {
		return nil, fmt.Errorf("author: decoding user %q: %w", username, err)
	}
	return &ud, nil
}

func (a *Authenticator) putUser(username string, ud *userData) error {

	data, err := json.Marshal(ud)
	if err != nil {
		return err
	}
	return a.userStore.Set(username, bytes.NewReader(data))
}

// getSession reads the session record; returns nil, nil when the session does not exist.
func (a *Authenticator) getSession(token string) (*sessionData, error) {

	rc, err := a.sessionStore.Get(sessionKey(token))
	if errors.Is(err, kevlar.ErrKeyNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	var sd sessionData
	if err = json.UnmarshalRead(rc, &sd); err != nil {
		return nil, fmt.Errorf("author: decoding session: %w", err)
	}
	return &sd, nil
}

func (a *Authenticator) putSession(token string, sd *sessionData) error {

	data, err := json.Marshal(sd)
	if err != nil {
		return err
	}
	return a.sessionStore.Set(sessionKey(token), bytes.NewReader(data))
}
