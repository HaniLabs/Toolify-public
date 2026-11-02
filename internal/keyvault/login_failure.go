package keyvault

import "errors"

// LoginFailure identifies the boundary that failed, never provider text or a
// guarantee that no side effect occurred. Every failure still fences replay.
type LoginFailure string

const (
	LoginTransportUnavailable LoginFailure = "transport_unavailable"
	LoginProviderRefused      LoginFailure = "provider_refused"
	LoginResponseInvalid      LoginFailure = "response_invalid"
	LoginBindingMismatch      LoginFailure = "binding_mismatch"
	LoginJournalFailed        LoginFailure = "journal_failed"
	LoginInterrupted          LoginFailure = "interrupted"
)

func (f LoginFailure) Error() string { return "site login failed: " + PublicLoginFailure(string(f)) }

// PublicLoginFailure also projects loaded records: unrecognized stored values
// must never become arbitrary public error text.
func PublicLoginFailure(reason string) string {
	switch LoginFailure(reason) {
	case LoginTransportUnavailable, LoginProviderRefused, LoginResponseInvalid,
		LoginBindingMismatch, LoginJournalFailed, LoginInterrupted:
		return reason
	}
	if reason == "" {
		return ""
	}
	return "outcome_unknown"
}

func loginFailureReason(err error) string {
	var failure LoginFailure
	if errors.As(err, &failure) {
		return PublicLoginFailure(string(failure))
	}
	return string(LoginTransportUnavailable)
}
