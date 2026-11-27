package portal

import (
	"errors"
	"net/http"

	"github.com/rsipka/ReacherCM-Sync/internal/store"
)

func (p *Portal) deviceVaultPolicy(w http.ResponseWriter, r *http.Request) {
	policy, err := p.store.DeviceVaultPolicy(r.Context(), deviceBearer(r))
	switch {
	case errors.Is(err, store.ErrDeviceToken):
		vaultUnauthorized(w)
	case err != nil:
		fail(w, err)
	default:
		jsonResponse(w, http.StatusOK, policy)
	}
}
