// Package version identifies this build and the daemon–supervisor protocol.
package version

import "runtime/debug"

// SupervisorProtocol is the version of the API between the daemon and the
// supervisors it starts (secret delivery, control endpoints). Bump it when
// that API changes incompatibly: a running supervisor that reports another
// version was started by a different bulkhead and must be restarted to
// take updates. Supervisors from before this existed report 0.
//
// 1: credential values carry the host they are bound to.
const SupervisorProtocol = 1

// Build is the VCS revision this binary was built from, with "+dirty" when
// it had uncommitted changes; empty when unknown.
func Build() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	var rev, dirty string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				dirty = "+dirty"
			}
		}
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if rev == "" {
		return ""
	}
	return rev + dirty
}
