//go:build linux

package supervisor

import (
	"github.com/gmihovics/bulkhead/internal/vmm"
	"github.com/gmihovics/bulkhead/internal/vmm/cloudhv"
)

func defaultBackend() vmm.Backend { return cloudhv.New() }
