//go:build linux

// bulkhead-agent is the in-guest init and control agent. It is not stored in the
// sandbox image: the host passes it to the kernel in an initramfs on every
// boot, so a guest always runs the agent its host was built with.
//
// It runs in three roles:
//
//  1. stage0, PID 1 in the initramfs (/init): mounts the real root, copies
//     itself into a tmpfs inside it, switches root and re-execs as role 2.
//  2. init, PID 1 in the real root: mounts pseudo-filesystems, starts role 3,
//     and reaps every orphaned process. Keeping the reaper separate from the
//     server means the server's exec.Cmd.Wait calls never race wait4(-1).
//  3. serve: fetches the boot config and serves exec requests over vsock.
package main

import (
	"fmt"
	"os"
)

// agentPath is where stage0 places the agent inside the real root. /run is a
// tmpfs, so nothing is written to the sandbox's disk.
const agentPath = "/run/bulkhead/agent"

func main() {
	role := ""
	if len(os.Args) > 1 {
		role = os.Args[1]
	}
	switch {
	case os.Getpid() == 1 && role == "init":
		runInit()
	case os.Getpid() == 1:
		runStage0()
	case role == "serve":
		runServe()
	default:
		fmt.Fprintln(os.Stderr, "bulkhead-agent runs as the guest init; it is not meant to be started by hand")
		os.Exit(2)
	}
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "bulkhead-agent: "+format+"\n", args...)
}
