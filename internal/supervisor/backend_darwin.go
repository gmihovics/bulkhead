//go:build darwin

package supervisor

import (
	"bulkhead/internal/vmm"
	"bulkhead/internal/vmm/vz"
)

func defaultBackend() vmm.Backend { return vz.New() }
