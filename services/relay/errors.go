package main

import (
	"encoding/json"
	"errors"
	"regexp"
)

var (
	errAccessDenied      = errors.New("access denied")
	errAuthUnavailable   = errors.New("authorization service unavailable")
	errDestinationDenied = errors.New("destination denied")
	errDNSFailed         = errors.New("DNS resolution failed")
	errInvalidTarget     = errors.New("invalid target")
	errNoIPv6            = errors.New("no IPv6 for this client")
)

// accessDenied is a refusal of the policy service: why (its reason key), and the client whose
// credential it was when the service knows it. errors.Is(err, errAccessDenied) holds.
type accessDenied struct{ reason, client string }

func (e accessDenied) Error() string { return "access denied: " + e.reason }

func (e accessDenied) Is(target error) bool { return target == errAccessDenied }

var (
	denyReasonRE = regexp.MustCompile(`^[a-z_]{1,40}$`)
	clientNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$`)
)

// deniedBy reads the policy service's answer to a refused credential; anything else than a
// reason key and a client name is dropped.
func deniedBy(body []byte) accessDenied {
	var answer struct {
		Reason string `json:"reason"`
		Client string `json:"client"`
	}
	_ = json.Unmarshal(body, &answer)
	d := accessDenied{}
	if denyReasonRE.MatchString(answer.Reason) {
		d.reason = answer.Reason
	}
	if clientNameRE.MatchString(answer.Client) {
		d.client = answer.Client
	}
	return d
}
