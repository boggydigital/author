package author

import "errors"

var (
	// ErrUsernameExists is returned by CreateUser when the username is taken.
	ErrUsernameExists = errors.New("author: username already exists")
	// ErrUsernameNotFound is returned when no user has the given username.
	ErrUsernameNotFound = errors.New("author: username not found")
	// ErrUsernamePasswordMissing is returned when a login lacks a username or a password.
	ErrUsernamePasswordMissing = errors.New("author: username is missing a password")
	// ErrUsernamePasswordMismatch is returned when credentials do not match; unknown users and wrong passwords are indistinguishable.
	ErrUsernamePasswordMismatch = errors.New("author: username password mismatch")
	// ErrSessionExpired is returned when a session is past its effective expiry.
	ErrSessionExpired = errors.New("author: session expired")
	// ErrSessionNotValid is returned when a session token is unknown or malformed.
	ErrSessionNotValid = errors.New("author: session is not valid")
	// ErrRoleNotSatisfied is returned when a session's role is not one of the required roles.
	ErrRoleNotSatisfied = errors.New("author: required role not granted")
	// ErrTooManyAttempts is returned while an IP is locked out of login.
	ErrTooManyAttempts = errors.New("author: too many login attempts")
	// ErrNoUsers is returned when the user store is empty.
	ErrNoUsers = errors.New("author: no users found")
	// ErrInvalidUsername is returned when a username violates the key constraints.
	ErrInvalidUsername = errors.New("author: invalid username")
	// ErrInvalidPassword is returned when a password is empty or too long.
	ErrInvalidPassword = errors.New("author: invalid password")
	// ErrInvalidRole is returned when a role is not one of the known roles.
	ErrInvalidRole = errors.New("author: invalid role")
)

// IsNotAuthenticated reports whether err indicates failed authentication.
// Unknown-user and wrong-password failures both surface as
// ErrUsernamePasswordMismatch, so one check covers them.
func IsNotAuthenticated(err error) bool {
	return errors.Is(err, ErrUsernamePasswordMismatch) ||
		errors.Is(err, ErrUsernamePasswordMissing) ||
		errors.Is(err, ErrSessionNotValid) ||
		errors.Is(err, ErrSessionExpired)
}
