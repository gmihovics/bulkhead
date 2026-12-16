// Package clocksync estimates how far a guest's clock is from its host's.
//
// Guests have no network, so no NTP, and a VM's clock stops advancing while
// its host sleeps. The agent periodically asks the host for the time over
// vsock and steps the guest clock when it has drifted.
package clocksync

import "time"

const (
	// StepThreshold is the smallest offset worth correcting.
	StepThreshold = 500 * time.Millisecond
	// MaxRoundTrip bounds how stale a reply may be and still be trusted.
	MaxRoundTrip = time.Second
)

// Offset returns how far the local clock must move to match the host.
// hostNano is the host's time when it answered; sent and received are the
// local times the request left and the reply arrived. The reply is assumed
// to have taken half the round trip, measured on the monotonic clock.
// Positive means the local clock is behind.
func Offset(hostNano int64, sent, received time.Time) time.Duration {
	rtt := received.Sub(sent) // monotonic: unaffected by the drift itself
	hostNow := time.Unix(0, hostNano).Add(rtt / 2)
	return hostNow.Sub(received.Round(0)) // Round(0) compares wall clocks
}

// Decide reports whether a measurement should step the clock: the offset
// is large enough to matter and the round trip short enough to trust.
func Decide(offset, roundTrip time.Duration) bool {
	if roundTrip < 0 || roundTrip > MaxRoundTrip {
		return false
	}
	return offset >= StepThreshold || offset <= -StepThreshold
}
