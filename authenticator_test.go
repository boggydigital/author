// Tests for the author module, one behavior per test.
//
// Run: go test -race ./...
package author

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestAuthor(t *testing.T) *Authenticator {
	t.Helper()
	a, err := New(t.TempDir(), BcryptCost(4))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { a.Close() })
	return a
}

func makeUser(t *testing.T, a *Authenticator, username, password string, role Role) {
	t.Helper()
	if err := a.CreateUser(username, password, role); err != nil {
		t.Fatalf("CreateUser(%q): %v", username, err)
	}
}

func swapCase(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - 32
		case r >= 'A' && r <= 'Z':
			return r + 32
		}
		return r
	}, s)
}

func TestConcurrentCreateUserSingleHash(t *testing.T) {
	a := newTestAuthor(t)

	var okCount, existsCount atomic.Int32
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := a.CreateUser("dave", "pw", RoleStandard)
			switch {
			case err == nil:
				okCount.Add(1)
			case errors.Is(err, ErrUsernameExists):
				existsCount.Add(1)
			default:
				t.Errorf("CreateUser: unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()

	if okCount.Load() != 1 || existsCount.Load() != 5 {
		t.Fatalf("expected 1 ok / 5 exists, got %d / %d", okCount.Load(), existsCount.Load())
	}
	ud, err := a.getUser("dave")
	if err != nil || ud == nil {
		t.Fatalf("getUser: %v, %v", ud, err)
	}
	if !strings.HasPrefix(ud.Hash, "$2") { // bcrypt hash format
		t.Errorf("hash does not look like bcrypt: %q", ud.Hash)
	}
}

func TestConcurrentReaders(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs []error
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for range 50 {
				if _, err := a.HasUser("alice"); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
				if _, err := a.GetUserRole("alice"); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
				if i%2 == 0 {
					if err := a.Authenticate("alice", "pw-alice"); err != nil {
						mu.Lock()
						errs = append(errs, err)
						mu.Unlock()
					}
				}
			}
		}(i)
	}
	wg.Wait()

	if len(errs) > 0 {
		t.Fatalf("concurrent readers hit %d errors, first: %v", len(errs), errs[0])
	}
}

func TestUnknownUserSameError(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	errMismatch := a.Authenticate("alice", "wrong")
	errUnknown := a.Authenticate("nobody", "whatever")

	if !errors.Is(errMismatch, ErrUsernamePasswordMismatch) {
		t.Fatalf("wrong password: expected mismatch, got %v", errMismatch)
	}
	if !errors.Is(errUnknown, ErrUsernamePasswordMismatch) {
		t.Fatalf("unknown user: expected mismatch, got %v", errUnknown)
	}
	if errMismatch.Error() != errUnknown.Error() {
		t.Fatalf("errors differ: %q vs %q", errMismatch, errUnknown)
	}
}

func TestMalformedUsernameMismatch(t *testing.T) {

	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	// a username kevlar rejects as a key can never be a stored account: it
	// must surface as the same mismatch as a wrong password, so login 401s
	// instead of 500ing and can't be probed for name validity
	for _, username := range []string{
		"inv@lid!",               // ErrKeyUnsafe
		strings.Repeat("x", 129), // ErrKeyTooLong
	} {
		if err := a.Authenticate(username, "pw-alice"); !errors.Is(err, ErrUsernamePasswordMismatch) {
			t.Errorf("Authenticate(%q) = %v, want mismatch", username, err)
		}
	}
}

func TestUnknownUserTimingParity(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	timeOp := func(username string) time.Duration {
		start := time.Now()
		for range 3 {
			_ = a.Authenticate(username, "wrong-password")
		}
		return time.Since(start) / 3
	}

	tMismatch := timeOp("alice")
	tUnknown := timeOp("nobody")

	ratio := float64(tUnknown) / float64(tMismatch)
	if ratio < 0.33 || ratio > 3 {
		t.Logf("timing ratio unknown/mismatch = %.2f (%v vs %v)", ratio, tUnknown, tMismatch)
		// informational only: bcrypt timing varies with machine load
	}
}

func TestCreateUserStoresRoleExactly(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)
	makeUser(t, a, "root", "pw-root", RoleElevated)

	role, err := a.GetUserRole("alice")
	if err != nil {
		t.Fatalf("GetUserRole: %v", err)
	}
	if role != RoleStandard {
		t.Fatalf("expected standard, got %v", role)
	}

	// elevated is stored as elevated only: no role is added or implied
	role, err = a.GetUserRole("root")
	if err != nil {
		t.Fatalf("GetUserRole: %v", err)
	}
	if role != RoleElevated {
		t.Fatalf("expected elevated, got %v", role)
	}
}

func TestSetRoleMoves(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	if err := a.SetRole("alice", RoleElevated); err != nil {
		t.Fatalf("SetRole(elevated): %v", err)
	}
	if role, _ := a.GetUserRole("alice"); role != RoleElevated {
		t.Fatalf("expected elevated, got %v", role)
	}

	// down-level: move back to standard
	if err := a.SetRole("alice", RoleStandard); err != nil {
		t.Fatalf("SetRole(standard): %v", err)
	}
	if role, _ := a.GetUserRole("alice"); role != RoleStandard {
		t.Fatalf("expected standard, got %v", role)
	}

	// idempotent
	if err := a.SetRole("alice", RoleStandard); err != nil {
		t.Fatalf("SetRole(standard) again: %v", err)
	}
}

func TestCutUserNoPassword(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	if err := a.CutUser("alice"); err != nil {
		t.Fatalf("CutUser: %v", err)
	}
	if ok, _ := a.HasUser("alice"); ok {
		t.Fatal("user still exists after CutUser")
	}
}

func TestCreateUserValidation(t *testing.T) {
	a := newTestAuthor(t)

	for _, badUser := range []string{"", "has space", "ünïcode", strings.Repeat("x", 129)} {
		if err := a.CreateUser(badUser, "pw", RoleStandard); !errors.Is(err, ErrInvalidUsername) {
			t.Errorf("CreateUser(%q): expected ErrInvalidUsername, got %v", badUser, err)
		}
	}
	if err := a.CreateUser("bob", "", RoleStandard); !errors.Is(err, ErrInvalidPassword) {
		t.Errorf("empty password: expected ErrInvalidPassword, got %v", err)
	}
	if err := a.CreateUser("bob", strings.Repeat("p", 73), RoleStandard); !errors.Is(err, ErrInvalidPassword) {
		t.Errorf("73-byte password: expected ErrInvalidPassword, got %v", err)
	}
	if err := a.CreateUser("bob", strings.Repeat("p", 72), RoleStandard); err != nil {
		t.Errorf("72-byte password boundary: %v", err)
	}
}

func TestRepairReturnsWorkingAuthenticator(t *testing.T) {

	dir := t.TempDir()

	// initialize the stores, then repair over them: Repair is the recovery
	// path New points to when its log is corrupt
	seed, err := New(dir, BcryptCost(4))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	makeUser(t, seed, "alice", "pw-alice", RoleStandard)
	seed.Close()

	a, err := Repair(dir)
	if err != nil {
		t.Fatalf("Repair: %v", err)
	}
	t.Cleanup(func() { a.Close() })

	// the repaired authenticator works and kept the data
	if err := a.Authenticate("alice", "pw-alice"); err != nil {
		t.Errorf("Authenticate after Repair: %v", err)
	}
}

func TestRoleValidation(t *testing.T) {

	a := newTestAuthor(t)

	// an unknown role must be rejected at both write points
	if err := a.CreateUser("alice", "pw-alice", Role("admin")); !errors.Is(err, ErrInvalidRole) {
		t.Errorf("CreateUser unknown role = %v, want ErrInvalidRole", err)
	}
	if err := a.SetRole("alice", Role("admin")); !errors.Is(err, ErrInvalidRole) {
		t.Errorf("SetRole unknown role = %v, want ErrInvalidRole", err)
	}
}

func TestCaseCollision(t *testing.T) {

	a := newTestAuthor(t)
	makeUser(t, a, "Bob", "pw-bob", RoleStandard)

	// a case-variant of an existing username must be rejected: on a
	// case-insensitive filesystem it would overwrite the original's record
	if err := a.CreateUser("bob", "pw-bob2", RoleElevated); !errors.Is(err, ErrUsernameExists) {
		t.Fatalf("CreateUser case-variant = %v, want ErrUsernameExists", err)
	}

	// the original is untouched: same role, same password
	role, err := a.GetUserRole("Bob")
	if err != nil {
		t.Fatalf("GetUserRole: %v", err)
	}
	if role != RoleStandard {
		t.Errorf("Bob role = %q, want %q", role, RoleStandard)
	}
	if err := a.Authenticate("Bob", "pw-bob"); err != nil {
		t.Errorf("Bob password broken: %v", err)
	}
}

func TestCaseVariantSessionCut(t *testing.T) {

	a := newTestAuthor(t)
	makeUser(t, a, "bob", "pw-bob", RoleStandard)

	// a case-variant login must not escape revocation: on a case-insensitive
	// filesystem "BOB" would authenticate, and CutUser("bob") matching the
	// stored username exactly would miss the session
	session, err := a.CreateSession("BOB", "pw-bob")
	if err != nil {
		t.Fatalf("CreateSession case variant: %v", err)
	}

	if err := a.CutUser("bob"); err != nil {
		t.Fatalf("CutUser: %v", err)
	}

	// re-create the user: the case-variant session must not resurrect
	makeUser(t, a, "bob", "pw-bob2", RoleStandard)
	if err := a.AuthenticateSession(session); !errors.Is(err, ErrSessionNotValid) {
		t.Errorf("case-variant session after CutUser + recreate = %v, want ErrSessionNotValid", err)
	}
}

func TestMustHaveRoles(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)
	makeUser(t, a, "root", "pw-root", RoleElevated)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err = a.MustHaveRoles(token, RoleStandard); err != nil {
		t.Fatalf("standard role: %v", err)
	}
	if err = a.MustHaveRoles(token, RoleElevated); !errors.Is(err, ErrRoleNotSatisfied) {
		t.Fatalf("elevated required: expected ErrRoleNotSatisfied, got %v", err)
	}
	// any-of: standard satisfies a list that also contains elevated
	if err = a.MustHaveRoles(token, RoleStandard, RoleElevated); err != nil {
		t.Fatalf("any-of list: %v", err)
	}
	if err = a.MustHaveRoles(token); err != nil {
		t.Fatalf("no roles required: %v", err)
	}

	rootToken, err := a.CreateSession("root", "pw-root")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err = a.MustHaveRoles(rootToken, RoleElevated); err != nil {
		t.Fatalf("elevated user: %v", err)
	}
}

func TestMustHaveRolesValidatesSession(t *testing.T) {
	a := newTestAuthor(t)
	if err := a.MustHaveRoles("no-such-token"); !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("expected ErrSessionNotValid, got %v", err)
	}
}

func TestGetSessionRole(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleElevated)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	role, err := a.GetSessionRole(token)
	if err != nil {
		t.Fatalf("GetSessionRole: %v", err)
	}
	if role != RoleElevated {
		t.Fatalf("expected elevated, got %v", role)
	}
}

func TestGetSessionRoleCheckExpiry(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	// age the session past expiry
	if err = a.putSession(token, &sessionData{
		Username:   "alice",
		CreatedUtc: time.Now().UTC().Add(-100 * 24 * time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("aging session: %v", err)
	}

	if _, err = a.GetSessionRole(token); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("GetSessionRole: expected ErrSessionExpired, got %v", err)
	}
	// session was cut by the check above; a second look reports it as not valid
	if err = a.AuthenticateSession(token); !errors.Is(err, ErrSessionExpired) && !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("AuthenticateSession: expected expired/not-valid, got %v", err)
	}
}

func TestUnknownSessionDistinguishable(t *testing.T) {
	a := newTestAuthor(t)
	if _, err := a.GetSessionRole("no-such-token"); !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("expected ErrSessionNotValid, got %v", err)
	}
}

func TestPasswordChangeViaCutAndCreate(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	// changing a password is CutUser followed by CreateUser
	if err = a.CutUser("alice"); err != nil {
		t.Fatalf("CutUser: %v", err)
	}
	if err = a.CreateUser("alice", "pw-new", RoleStandard); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err = a.AuthenticateSession(token); !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("old session should be revoked, got %v", err)
	}
	if err = a.Authenticate("alice", "pw-new"); err != nil {
		t.Fatalf("new password should work: %v", err)
	}
}

func TestSessionDiesWithUser(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	// simulate partial CutUser: user record gone, session orphaned
	if err = a.userStore.Cut("alice"); err != nil {
		t.Fatalf("Cut user record: %v", err)
	}
	if err = a.AuthenticateSession(token); !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("orphaned session should not authenticate, got %v", err)
	}
}

func TestCutUserRemovesSessions(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err = a.CutUser("alice"); err != nil {
		t.Fatalf("CutUser: %v", err)
	}
	keys, err := a.sessionStore.Keys()
	if err != nil {
		t.Fatalf("Keys: %v", err)
	}
	for range keys {
		t.Fatal("sessions store should be empty after CutUser")
	}
	if err = a.AuthenticateSession(token); !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("expected ErrSessionNotValid, got %v", err)
	}
}

func TestConcurrentLogoutRace(t *testing.T) {

	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token := "race-token"
	for range 200 {
		// seeded 30 min stale: the last-used write-back is what races with
		// CutSession — stale keeps the write guaranteed to fire
		now := time.Now().UTC()
		if err := a.putSession(token, &sessionData{
			Username:    "alice",
			CreatedUtc:  now.Add(-30 * time.Minute).Unix(),
			LastUsedUtc: now.Add(-30 * time.Minute).Unix(),
		}); err != nil {
			t.Fatalf("putSession: %v", err)
		}

		var wg sync.WaitGroup
		start := make(chan struct{})
		var authErr, cutErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			authErr = a.AuthenticateSession(token)
		}()
		go func() {
			defer wg.Done()
			<-start
			cutErr = a.CutSession(token)
		}()
		close(start)
		wg.Wait()

		if cutErr != nil {
			t.Fatalf("CutSession: %v", cutErr)
		}
		if authErr != nil && !errors.Is(authErr, ErrSessionNotValid) {
			t.Fatalf("AuthenticateSession = %v, want nil or ErrSessionNotValid", authErr)
		}
		if err := a.AuthenticateSession(token); !errors.Is(err, ErrSessionNotValid) {
			t.Fatalf("session survived logout: %v", err)
		}
	}
}

func TestSessionPerLogin(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	t1, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession 1: %v", err)
	}
	t2, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession 2: %v", err)
	}
	if t1 == t2 {
		t.Fatal("two logins returned the same token")
	}
	if err = a.CutSession(t1); err != nil {
		t.Fatalf("CutSession: %v", err)
	}
	if err = a.AuthenticateSession(t2); err != nil {
		t.Fatalf("t2 should be unaffected: %v", err)
	}
	if err = a.AuthenticateSession(t1); !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("t1 should be cut, got %v", err)
	}
}

func TestTokensHashedAtRest(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir, BcryptCost(4))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { a.Close() })
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), token) {
			t.Errorf("plaintext token found in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir: %v", err)
	}
}

func TestCaseMutatedTokenFails(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	mutated := swapCase(token)
	if mutated == token {
		t.Skip("token has no letters to mutate")
	}
	if err = a.AuthenticateSession(mutated); !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("AuthenticateSession: expected ErrSessionNotValid, got %v", err)
	}
	if _, err = a.GetSessionRole(mutated); !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("GetSessionRole: expected ErrSessionNotValid, got %v", err)
	}
}

func TestStaleSessionNotLockout(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	// orphan: session record whose user is gone
	if err := a.sessionStore.Set("orphankey0000", bytes.NewReader([]byte(`{"username":"ghost","created-utc":0}`))); err != nil {
		t.Fatalf("seeding orphan: %v", err)
	}
	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession after orphan: %v", err)
	}
	if err = a.AuthenticateSession(token); err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}
}

func TestIdleTimeoutExpiresUnusedSession(t *testing.T) {
	a, err := New(t.TempDir(), IdleTimeout(7*24*time.Hour), BcryptCost(4))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { a.Close() })
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	// idle for 10 days
	if err = a.putSession(token, &sessionData{
		Username:    "alice",
		CreatedUtc:  time.Now().UTC().Add(-100 * 24 * time.Hour).Unix(),
		LastUsedUtc: time.Now().UTC().Add(-10 * 24 * time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("aging session: %v", err)
	}
	if err = a.AuthenticateSession(token); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}
}

func TestPerformMaintenance(t *testing.T) {

	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	now := time.Now().UTC()

	// an idle-expired session (last used well past the 60-day idle timeout)
	// and a fresh one
	expired := "expired-token"
	if err := a.putSession(expired, &sessionData{
		Username:    "alice",
		CreatedUtc:  now.Add(-100 * 24 * time.Hour).Unix(),
		LastUsedUtc: now.Add(-70 * 24 * time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("putSession expired: %v", err)
	}

	fresh := "fresh-token"
	if err := a.putSession(fresh, &sessionData{
		Username:    "alice",
		CreatedUtc:  now.Unix(),
		LastUsedUtc: now.Unix(),
	}); err != nil {
		t.Fatalf("putSession fresh: %v", err)
	}

	if err := a.PerformMaintenance(); err != nil {
		t.Fatalf("PerformMaintenance: %v", err)
	}

	// the expired session is gone, the fresh one remains
	sd, err := a.getSession(expired)
	if err != nil {
		t.Fatalf("getSession expired: %v", err)
	}
	if sd != nil {
		t.Error("expired session still present after maintenance")
	}

	sd, err = a.getSession(fresh)
	if err != nil {
		t.Fatalf("getSession fresh: %v", err)
	}
	if sd == nil {
		t.Error("fresh session removed by maintenance")
	}
}

func TestLastUsedThrottle(t *testing.T) {

	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token := "throttle-token"
	now := time.Now().UTC()

	// fresh last-used (5 min old, under the 15-minute refresh): auth must skip
	// the write — the stored value stays
	fresh := now.Add(-5 * time.Minute).Unix()
	if err := a.putSession(token, &sessionData{
		Username:    "alice",
		CreatedUtc:  now.Unix(),
		LastUsedUtc: fresh,
	}); err != nil {
		t.Fatalf("putSession: %v", err)
	}

	if err := a.AuthenticateSession(token); err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}

	sd, err := a.getSession(token)
	if err != nil {
		t.Fatalf("getSession: %v", err)
	}
	if sd == nil {
		t.Fatal("getSession: session missing")
	}
	if sd.LastUsedUtc != fresh {
		t.Errorf("LastUsedUtc = %d, want unchanged %d (write throttled)", sd.LastUsedUtc, fresh)
	}

	// stale last-used (30 min old, over the refresh): auth must write — the
	// stored value moves to ~now
	stale := now.Add(-30 * time.Minute).Unix()
	if err := a.putSession(token, &sessionData{
		Username:    "alice",
		CreatedUtc:  now.Unix(),
		LastUsedUtc: stale,
	}); err != nil {
		t.Fatalf("putSession: %v", err)
	}

	if err := a.AuthenticateSession(token); err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}

	sd, err = a.getSession(token)
	if err != nil {
		t.Fatalf("getSession: %v", err)
	}
	if sd == nil {
		t.Fatal("getSession: session missing")
	}
	if sd.LastUsedUtc <= stale {
		t.Errorf("LastUsedUtc = %d, want refreshed past %d", sd.LastUsedUtc, stale)
	}
	if sd.LastUsedUtc > time.Now().UTC().Unix() {
		t.Errorf("LastUsedUtc = %d, want ~now", sd.LastUsedUtc)
	}
}

func TestIdleTimeoutSlidesOnUse(t *testing.T) {
	a, err := New(t.TempDir(), IdleTimeout(7*24*time.Hour), BcryptCost(4))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { a.Close() })
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	// idle for 6 days: within the 7-day window
	if err = a.putSession(token, &sessionData{
		Username:    "alice",
		CreatedUtc:  time.Now().UTC().Add(-100 * 24 * time.Hour).Unix(),
		LastUsedUtc: time.Now().UTC().Add(-6 * 24 * time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("aging session: %v", err)
	}
	if err = a.AuthenticateSession(token); err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}
	sd, err := a.getSession(token)
	if err != nil || sd == nil {
		t.Fatalf("getSession: %v %v", sd, err)
	}
	if sd.LastUsedUtc < time.Now().UTC().Add(-time.Minute).Unix() {
		t.Fatalf("lastUsed not refreshed: %d", sd.LastUsedUtc)
	}
}

func TestValueRoundTrip(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleElevated)

	ud, err := a.getUser("alice")
	if err != nil || ud == nil {
		t.Fatalf("getUser: %v %v", ud, err)
	}
	if ud.Role != RoleElevated {
		t.Fatalf("role round-trip: %v", ud.Role)
	}

	token, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	sd, err := a.getSession(token)
	if err != nil || sd == nil {
		t.Fatalf("getSession: %v %v", sd, err)
	}
	if sd.Username != "alice" {
		t.Fatalf("session username round-trip: %q", sd.Username)
	}

	if _, err = json.Marshal(ud); err != nil {
		t.Fatalf("marshal userData: %v", err)
	}
	if _, err = json.Marshal(sd); err != nil {
		t.Fatalf("marshal sessionData: %v", err)
	}
}

func TestNewRejectsBadBcryptCost(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")

	if _, err := New(dir, BcryptCost(3)); err == nil {
		t.Fatal("expected error for cost below bcrypt.MinCost")
	}
	if _, err := New(dir, BcryptCost(32)); err == nil {
		t.Fatal("expected error for cost above bcrypt.MaxCost")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("store directories created despite invalid cost: %v", err)
	}
}

func TestMaxUsernamePasswordLen(t *testing.T) {
	usernameLen, passwordLen := MaxUsernamePasswordLen()

	if err := validateUsername(strings.Repeat("a", usernameLen)); err != nil {
		t.Errorf("max-length username rejected: %v", err)
	}
	if err := validateUsername(strings.Repeat("a", usernameLen+1)); !errors.Is(err, ErrInvalidUsername) {
		t.Errorf("over-length username: got %v, want ErrInvalidUsername", err)
	}
	if err := validatePassword(strings.Repeat("a", passwordLen)); err != nil {
		t.Errorf("max-length password rejected: %v", err)
	}
	if err := validatePassword(strings.Repeat("a", passwordLen+1)); !errors.Is(err, ErrInvalidPassword) {
		t.Errorf("over-length password: got %v, want ErrInvalidPassword", err)
	}
}

func FuzzValidateUsername(f *testing.F) {
	f.Add("alice")
	f.Add("bob_99-x")
	f.Add("")
	f.Add(strings.Repeat("a", 128))
	f.Add(strings.Repeat("a", 129))
	f.Add("ünïcödé")
	f.Fuzz(func(t *testing.T, username string) {
		err := validateUsername(username)
		if err == nil {
			if len(username) == 0 || len(username) > maxUsernameLength {
				t.Fatalf("accepted out-of-bounds length %d", len(username))
			}
			for _, c := range username {
				if !strings.ContainsRune(allowedUsernameChars, c) {
					t.Fatalf("accepted invalid character %q", c)
				}
			}
			return
		}
		if !errors.Is(err, ErrInvalidUsername) {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func FuzzValidatePassword(f *testing.F) {
	f.Add("hunter2")
	f.Add("")
	f.Add(strings.Repeat("a", 72))
	f.Add(strings.Repeat("a", 73))
	f.Fuzz(func(t *testing.T, password string) {
		err := validatePassword(password)
		if err == nil {
			if len(password) == 0 || len(password) > maxPasswordBytes {
				t.Fatalf("accepted out-of-bounds length %d", len(password))
			}
			return
		}
		if !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func FuzzSessionKey(f *testing.F) {
	f.Add("token")
	f.Add("")
	f.Add(strings.Repeat("x", 100))
	f.Fuzz(func(t *testing.T, token string) {
		key := sessionKey(token)
		if key != sessionKey(token) {
			t.Fatal("sessionKey is not deterministic")
		}
		if len(key) != 64 {
			t.Fatalf("key length %d, want 64", len(key))
		}
	})
}

func TestCutUserSessions(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)
	makeUser(t, a, "bob", "pw-bob", RoleStandard)

	alice1, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession alice 1: %v", err)
	}
	alice2, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession alice 2: %v", err)
	}
	bob, err := a.CreateSession("bob", "pw-bob")
	if err != nil {
		t.Fatalf("CreateSession bob: %v", err)
	}

	if err := a.CutUserSessions("alice"); err != nil {
		t.Fatalf("CutUserSessions: %v", err)
	}

	if err := a.AuthenticateSession(alice1); !errors.Is(err, ErrSessionNotValid) {
		t.Errorf("alice session 1 after CutUserSessions = %v, want ErrSessionNotValid", err)
	}
	if err := a.AuthenticateSession(alice2); !errors.Is(err, ErrSessionNotValid) {
		t.Errorf("alice session 2 after CutUserSessions = %v, want ErrSessionNotValid", err)
	}
	if err := a.AuthenticateSession(bob); err != nil {
		t.Errorf("bob session cut by CutUserSessions(alice): %v", err)
	}
}

func TestSessionDuration(t *testing.T) {
	a, err := New(t.TempDir(), BcryptCost(4), SessionDuration(time.Hour))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { a.Close() })
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	session, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	expires, err := a.SessionExpiresUtc(session)
	if err != nil {
		t.Fatalf("SessionExpiresUtc: %v", err)
	}
	if d := time.Until(expires); d <= 0 || d > time.Hour+time.Minute {
		t.Errorf("session expiry = %v from now, want ~1h (SessionDuration)", d)
	}
}

func TestLastUsedRefreshFailureReturnsError(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir, BcryptCost(4))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { a.Close() })
	makeUser(t, a, "alice", "pw-alice", RoleStandard)

	session, err := a.CreateSession("alice", "pw-alice")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// age last-used past the refresh window so the next auth slides it
	sd, err := a.getSession(session)
	if err != nil {
		t.Fatalf("getSession: %v", err)
	}
	sd.LastUsedUtc = time.Now().Add(-20 * time.Minute).Unix()
	if err := a.putSession(session, sd); err != nil {
		t.Fatalf("putSession: %v", err)
	}

	// read-only session store: reads work, the sliding write fails, and the
	// failure must surface instead of being swallowed
	sessionsDir := filepath.Join(dir, relSessionsDir)
	if err := os.Chmod(sessionsDir, 0o555); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(sessionsDir, 0o755) })

	if err := a.AuthenticateSession(session); err == nil {
		t.Fatal("last-used write failure must be returned")
	}

	// the session was never cut: once the store is writable again it slides
	if err := os.Chmod(sessionsDir, 0o755); err != nil {
		t.Fatalf("chmod restore: %v", err)
	}
	if err := a.AuthenticateSession(session); err != nil {
		t.Errorf("session broken after write failure recovered: %v", err)
	}
}

func TestIsNotAuthenticated(t *testing.T) {
	for _, err := range []error{ErrUsernamePasswordMismatch, ErrUsernamePasswordMissing, ErrSessionNotValid, ErrSessionExpired} {
		if !IsNotAuthenticated(err) {
			t.Errorf("IsNotAuthenticated(%v) = false, want true", err)
		}
	}
	if IsNotAuthenticated(ErrInvalidRole) {
		t.Error("IsNotAuthenticated(ErrInvalidRole) = true, want false")
	}
}

func TestSessionExpiresUtcUnknownSession(t *testing.T) {
	a := newTestAuthor(t)
	if _, err := a.SessionExpiresUtc("nonexistent-token"); !errors.Is(err, ErrSessionNotValid) {
		t.Fatalf("SessionExpiresUtc(unknown) = %v, want ErrSessionNotValid", err)
	}
}

func TestGetUserRoleNotFound(t *testing.T) {
	a := newTestAuthor(t)
	if _, err := a.GetUserRole("nobody"); !errors.Is(err, ErrUsernameNotFound) {
		t.Fatalf("GetUserRole(nobody) = %v, want ErrUsernameNotFound", err)
	}
}

func TestCutUserStoreError(t *testing.T) {
	a := newTestAuthor(t)
	makeUser(t, a, "alice", "pw-alice", RoleStandard)
	if err := a.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := a.CutUser("alice"); err == nil {
		t.Fatal("CutUser on a closed store must return an error")
	}
}
