//go:build linux

package supervisor

import (
	"bulkhead/internal/vmm"
	"bulkhead/internal/vmm/cloudhv"
)

func defaultBackend() vmm.Backend { return cloudhv.New() }
