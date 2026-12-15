//go:build darwin

package supervisor

import (
	"github.com/gmihovics/bulkhead/internal/vmm"
	"github.com/gmihovics/bulkhead/internal/vmm/vz"
)

func defaultBackend() vmm.Backend { return vz.New() }
