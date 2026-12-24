package platform

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"
)

// The macOS helper only accepts indices into a fixed list of IPv4 networks.
// Interface names, gateways, file paths and shell commands never cross this
// channel. The parent still does all journal I/O as the logged-in user.
const (
	maxPlanSize  = 2 << 20
	maxReplySize = 4096
	addRoute     = 1
	delRoute     = 2
)

func writeAdminMessage(w io.Writer, data []byte) error {
	if err := binary.Write(w, binary.BigEndian, uint32(len(data))); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	_, err := w.Write(data)
	return err
}

func readAdminMessage(r io.Reader, limit uint32) ([]byte, error) {
	var length uint32
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	if length > limit {
		return nil, errors.New("TUN 授权消息过大")
	}
	data := make([]byte, length)
	_, err := io.ReadFull(r, data)
	return data, err
}

type adminPlan struct {
	prefixes []netip.Prefix
	wire     []byte
}

func (r *Routes) prepareAdminPlan(ctx context.Context, prefixes []netip.Prefix) (adminPlan, error) {
	// The kernel assigns a new utunN. No existing route can belong to it.
	plan, err := planPrefixes("", prefixes)
	if err != nil {
		return adminPlan{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, active := r.backend.(*adminRoutes); active {
		return adminPlan{}, errors.New("TUN 授权进程仍在使用，请先关闭 TUN")
	}
	// An old helper may have finished cleaning up since OpenRoutes. Recheck
	// the journal locally, before launching a helper for a different utun.
	if err := r.restore(ctx); err != nil {
		return adminPlan{}, err
	}
	if _, err := r.pending(ctx, plan); err != nil {
		return adminPlan{}, err
	}
	// The stack, local index and helper must use exactly the same list.
	result := adminPlan{prefixes: make([]netip.Prefix, len(plan))}
	for i, route := range plan {
		result.prefixes[i] = route.Prefix
	}
	result.wire, err = json.Marshal(result.prefixes)
	if len(result.wire) > maxPlanSize {
		return adminPlan{}, errors.New("TUN 路由列表过大")
	}
	return result, err
}

func readAdminPlan(r io.Reader) ([]netip.Prefix, error) {
	data, err := readAdminMessage(r, maxPlanSize)
	if err != nil {
		return nil, err
	}
	var prefixes []netip.Prefix
	if err := json.Unmarshal(data, &prefixes); err != nil || len(prefixes) == 0 {
		return nil, errors.New("TUN 路由列表无效")
	}
	for _, prefix := range prefixes {
		if !validRoutePrefix(prefix) || prefix != prefix.Masked() {
			return nil, errors.New("TUN 仅支持非默认 IPv4 网段")
		}
	}
	return prefixes, nil
}

// adminRoutes only replaces the two privileged writes. Calls are serialized
// by Routes.mu. A broken stream must never be reused for a later operation.
type adminRoutes struct {
	routesBackend
	conn    net.Conn
	indices map[Route]uint32
	replies chan []byte
	done    chan struct{}
}

func newAdminRoutes(backend routesBackend, conn net.Conn, name string, prefixes []netip.Prefix) *adminRoutes {
	indices := make(map[Route]uint32, len(prefixes))
	for i, prefix := range prefixes {
		indices[Route{Prefix: prefix, Interface: name}] = uint32(i)
	}
	a := &adminRoutes{routesBackend: backend, conn: conn, indices: indices, replies: make(chan []byte, 1), done: make(chan struct{})}
	go a.readReplies()
	return a
}

// Keep listening even when no route requests are in flight, so a helper that
// exits while the tunnel is idle is noticed before the next mode switch.
func (a *adminRoutes) readReplies() {
	defer close(a.done)
	defer close(a.replies)
	defer a.conn.Close()
	for {
		reply, err := readAdminMessage(a.conn, maxReplySize)
		if err != nil {
			return
		}
		select {
		case a.replies <- reply:
		default:
			return // More than one outstanding reply violates the protocol.
		}
	}
}

func (r *Routes) detachAdmin(a *adminRoutes) {
	r.mu.Lock()
	if r.backend == a {
		r.backend = a.routesBackend
	}
	r.mu.Unlock()
	a.conn.Close()
}

func (a *adminRoutes) Install(ctx context.Context, entry Route) error {
	return a.change(ctx, addRoute, entry)
}

func (a *adminRoutes) Remove(ctx context.Context, entry Route) error {
	return a.change(ctx, delRoute, entry)
}

func (a *adminRoutes) change(ctx context.Context, action byte, entry Route) error {
	index, ok := a.indices[entry]
	if !ok {
		return errors.New("路由不在本次 TUN 授权范围内")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Cancel a blocked write too. A timed-out stream may still deliver its
	// response later and must never be reused for a different route.
	stop := context.AfterFunc(requestCtx, func() { a.conn.Close() })
	defer stop()
	var request [5]byte
	request[0] = action
	binary.BigEndian.PutUint32(request[1:], index)
	if _, err := a.conn.Write(request[:]); err != nil {
		a.conn.Close()
		if requestCtx.Err() != nil {
			return requestCtx.Err()
		}
		return fmt.Errorf("TUN 授权连接已中断：%w", err)
	}
	select {
	case <-requestCtx.Done():
		a.conn.Close()
		return requestCtx.Err()
	case reply, open := <-a.replies:
		if !open {
			if requestCtx.Err() != nil {
				return requestCtx.Err()
			}
			return errors.New("TUN 授权连接已中断")
		}
		if len(reply) > 0 {
			return errors.New(string(reply))
		}
		return nil
	}
}

func serveAdminRoutes(conn io.ReadWriter, backend routesBackend, name string, prefixes []netip.Prefix) (result error) {
	written := make(map[netip.Prefix]bool)
	// The parent can exit between any two messages, including before receiving
	// an add acknowledgement. Retain the utun descriptor until this finishes.
	defer func() {
		if len(written) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		for prefix := range written {
			if ctx.Err() != nil {
				result = errors.Join(result, ctx.Err())
				return
			}
			entry := Route{Prefix: prefix, Interface: name}
			if err := applyAdminRoute(ctx, backend, written, delRoute, entry); err != nil {
				result = errors.Join(result, err)
			}
		}
	}()
	for {
		var request [5]byte
		if _, err := io.ReadFull(conn, request[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		index := binary.BigEndian.Uint32(request[1:])
		if index >= uint32(len(prefixes)) || (request[0] != addRoute && request[0] != delRoute) {
			return errors.New("TUN 路由请求无效")
		}
		entry := Route{Prefix: prefixes[index], Interface: name}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := applyAdminRoute(ctx, backend, written, request[0], entry)
		cancel()
		var reply []byte
		if err != nil {
			reply = []byte(err.Error())
			reply = reply[:min(len(reply), maxReplySize)]
		}
		if err := writeAdminMessage(conn, reply); err != nil {
			return err
		}
	}
}

func applyAdminRoute(ctx context.Context, backend routesBackend, written map[netip.Prefix]bool, action byte, entry Route) error {
	current, err := backend.Lookup(ctx, entry.Prefix)
	if err != nil {
		return err
	}
	if action == addRoute {
		if len(current) != 0 {
			if written[entry.Prefix] && len(current) == 1 && current[0] == entry {
				return nil
			}
			return errors.New("网段已有系统路由，已保留原路由")
		}
		if err := backend.Install(ctx, entry); err != nil {
			// The command may already have applied the route before its
			// verification timed out. Check again while this utun is pinned.
			if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
				check, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if live, lookupErr := backend.Lookup(check, entry.Prefix); lookupErr == nil && slices.Contains(live, entry) {
					written[entry.Prefix] = true
				}
			}
			return err
		}
		written[entry.Prefix] = true
		return nil
	}
	if !written[entry.Prefix] || !slices.Contains(current, entry) {
		delete(written, entry.Prefix)
		return nil
	}
	if err := backend.Remove(ctx, entry); err != nil {
		return err
	}
	delete(written, entry.Prefix)
	return nil
}
