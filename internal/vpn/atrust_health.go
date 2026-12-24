package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/atrust/auth"
)

var (
	ErrSessionExpired = errors.New("aTrust 会话已过期")
	ErrSessionRotated = errors.New("aTrust 会话已续期，需要重建隧道")
)

type sessionHealth struct {
	checkMu sync.Mutex // serialize refreshes without blocking snapshots or tunnel dials
	mu      sync.Mutex
	gateway string
	sid     string
	data    auth.ClientAuthData
	dial    client.DialContextFunc
	save    func([]byte) error
}

func (s *Session) CheckSession(ctx context.Context) error {
	if s.ec != nil {
		if s.ec.isExpired() {
			return ErrSessionExpired
		}
		return nil
	}
	return s.health.check(ctx)
}

// ClientData returns the latest serialized auth.ClientAuthData snapshot for this session.
func (s *Session) ClientData() ([]byte, error) {
	if s == nil || s.ec != nil {
		return nil, nil
	}
	return s.health.clientData()
}

func (h *sessionHealth) clientData() ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.data.DeviceID == "" && len(h.data.Cookies) == 0 && len(h.data.MACAddresses) == 0 && len(h.data.ServerVersionInfo) == 0 {
		return nil, nil
	}
	return json.Marshal(h.data)
}

func (h *sessionHealth) currentSID() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sid
}

func (h *sessionHealth) check(ctx context.Context) error {
	h.checkMu.Lock()
	defer h.checkMu.Unlock()

	h.mu.Lock()
	previous, data := h.sid, h.data
	h.mu.Unlock()

	// The upstream auth transport has no public idle-connection cleanup.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	control := auth.NewSessionContext(ctx, h.gateway, nil, func(_ context.Context, network, address string) (net.Conn, error) {
		conn, err := h.dial(ctx, network, address)
		if err == nil {
			context.AfterFunc(ctx, func() { _ = conn.Close() })
		}
		return conn, err
	})
	control.Restore(data.DeviceID, previous, data.Cookies)
	result, err := control.Refresh(ctx)
	if errors.Is(err, auth.ErrSessionInvalid) {
		return ErrSessionExpired
	}
	if err != nil {
		return err
	}
	data.Cookies = result.Cookies
	h.mu.Lock()
	h.sid, h.data = result.SID, data
	h.mu.Unlock()

	// Saving takes the service lock. Disconnect and Close may already hold
	// that lock while taking a snapshot, so never hold mu across this call.
	var saveErr error
	if h.save != nil {
		value, err := json.Marshal(data)
		if err != nil {
			saveErr = err
		} else {
			saveErr = h.save(value)
		}
	}
	if result.SID != previous {
		if saveErr != nil {
			return errors.Join(ErrSessionRotated, saveErr)
		}
		return ErrSessionRotated
	}
	return saveErr
}
