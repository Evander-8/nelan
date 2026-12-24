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

	// control is the persistent control-plane session used by Refresh. Keeping
	// it across checks preserves the CSRF token and cookie jar state that the
	// gateway may require for subsequent session maintenance requests.
	control *auth.Session
}

type healthConnTrackerKey struct{}

// healthConnTracker owns connections dialed during one health check. The
// upstream auth transport has no public idle-connection cleanup, so canceling
// the request context alone is insufficient once net/http detaches dials from
// request cancellation. Closing tracked connections after every check avoids
// retaining idle sockets while still allowing the control session to keep its
// CSRF and cookie state.
type healthConnTracker struct {
	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

func (t *healthConnTracker) add(conn net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	if t.conns == nil {
		t.conns = make(map[net.Conn]struct{})
	}
	t.conns[conn] = struct{}{}
	return true
}

func (t *healthConnTracker) closeAll() {
	t.mu.Lock()
	t.closed = true
	conns := t.conns
	t.conns = nil
	t.mu.Unlock()
	for conn := range conns {
		_ = conn.Close()
	}
}

func (s *Session) CheckSession(ctx context.Context) error {
	if s.ec != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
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

	if err := ctx.Err(); err != nil {
		return err
	}
	h.mu.Lock()
	previous, data := h.sid, h.data
	h.mu.Unlock()

	tracker := &healthConnTracker{}
	stopClose := context.AfterFunc(ctx, tracker.closeAll)
	defer stopClose()
	defer tracker.closeAll()
	ctx = context.WithValue(ctx, healthConnTrackerKey{}, tracker)
	if h.control == nil {
		control := auth.NewSessionContext(context.Background(), h.gateway, nil, func(dialCtx context.Context, network, address string) (net.Conn, error) {
			if h.dial == nil {
				return nil, errors.New("网关连接不可用")
			}
			conn, err := h.dial(dialCtx, network, address)
			if err != nil {
				return nil, err
			}
			tracker, _ := dialCtx.Value(healthConnTrackerKey{}).(*healthConnTracker)
			if tracker != nil && !tracker.add(conn) {
				_ = conn.Close()
				return nil, net.ErrClosed
			}
			return conn, nil
		})
		control.Restore(data.DeviceID, previous, data.Cookies)
		h.control = control
	}
	result, err := h.control.Refresh(ctx)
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
