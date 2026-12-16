//go:build linux

package main

import (
	"fmt"
	"time"

	"github.com/mdlayher/vsock"
	"golang.org/x/sys/unix"

	"github.com/gmihovics/bulkhead/internal/clocksync"
	"github.com/gmihovics/bulkhead/internal/proto"
)

// clockSyncInterval bounds how long the guest clock stays wrong after the
// host wakes from sleep.
const clockSyncInterval = 10 * time.Second

// syncClock keeps the guest clock in step with the host for the life of the
// agent. Failures are logged once until a sync succeeds again, so a
// supervisor without a time service (an older build) does not flood the log.
func syncClock() {
	failing := false
	for {
		err := stepToHostTime()
		switch {
		case err != nil && !failing:
			logf("clock sync: %v", err)
			failing = true
		case err == nil && failing:
			logf("clock sync: recovered")
			failing = false
		}
		time.Sleep(clockSyncInterval)
	}
}

func stepToHostTime() error {
	sent := time.Now()
	conn, err := vsock.Dial(vsock.Host, proto.TimePort, nil)
	if err != nil {
		return fmt.Errorf("dial host time service: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	var info proto.TimeInfo
	if err := proto.ReadJSON(conn, &info); err != nil {
		return fmt.Errorf("read host time: %w", err)
	}
	received := time.Now()

	offset := clocksync.Offset(info.UnixNano, sent, received)
	if !clocksync.Decide(offset, received.Sub(sent)) {
		return nil
	}
	tv := unix.NsecToTimeval(time.Now().Round(0).Add(offset).UnixNano())
	if err := unix.Settimeofday(&tv); err != nil {
		return fmt.Errorf("set clock: %w", err)
	}
	logf("clock stepped by %s to match the host", offset.Round(time.Millisecond))
	return nil
}
