package clocksync

import (
	"testing"
	"time"
)

func TestOffset(t *testing.T) {
	sent := time.Now()
	received := sent.Add(20 * time.Millisecond)

	// Host answered 10ms into a 20ms round trip, two hours ahead of us.
	host := received.Round(0).Add(2*time.Hour - 10*time.Millisecond)
	if got := Offset(host.UnixNano(), sent, received); got != 2*time.Hour {
		t.Errorf("guest behind by 2h: Offset = %s", got)
	}

	// In step: the host's answer is exactly our time at the midpoint.
	host = received.Round(0).Add(-10 * time.Millisecond)
	if got := Offset(host.UnixNano(), sent, received); got != 0 {
		t.Errorf("in step: Offset = %s", got)
	}

	// Guest ahead by 3s.
	host = received.Round(0).Add(-3*time.Second - 10*time.Millisecond)
	if got := Offset(host.UnixNano(), sent, received); got != -3*time.Second {
		t.Errorf("guest ahead by 3s: Offset = %s", got)
	}
}

func TestDecide(t *testing.T) {
	cases := []struct {
		offset, rtt time.Duration
		want        bool
	}{
		{2 * time.Hour, time.Millisecond, true},
		{-3 * time.Second, time.Millisecond, true},
		{StepThreshold, time.Millisecond, true},
		{100 * time.Millisecond, time.Millisecond, false}, // too small to matter
		{2 * time.Hour, 2 * time.Second, false},           // reply too stale to trust
		{2 * time.Hour, -time.Millisecond, false},
	}
	for _, c := range cases {
		if got := Decide(c.offset, c.rtt); got != c.want {
			t.Errorf("Decide(%s, rtt %s) = %v, want %v", c.offset, c.rtt, got, c.want)
		}
	}
}
