package author

import "errors"

var (
	ErrUsernameExists           = errors.New("author: username already exists")
	ErrUsernameNotFound         = errors.New("author: username not found")
	ErrUsernamePasswordMissing  = errors.New("author: username is missing a password")
	ErrUsernamePasswordMismatch = errors.New("author: username password mismatch")
	ErrSessionExpired           = errors.New("author: session expired")
	ErrSessionNotValid          = errors.New("author: session is not valid")
	ErrRoleNotSatisfied         = errors.New("author: required role not granted")
	ErrTooManyAttempts          = errors.New("author: too many login attempts")
	ErrNoUsers                  = errors.New("author: no users found")
	ErrInvalidUsername          = errors.New("author: invalid username")
	ErrInvalidPassword          = errors.New("author: invalid password")
	ErrInvalidRole              = errors.New("author: invalid role")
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
