package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Route is one system route nelan manages for the TUN data plane: the
// destination prefix, the interface it points at, and the next hop. A zero
// Gateway means the destination is directly reachable on the interface
// (on-link), which is how nelan installs every TUN route.
type Route struct {
	Prefix    netip.Prefix `json:"prefix"`
	Interface string       `json:"interface"`
	Gateway   netip.Addr   `json:"gateway"`
	Scoped    bool         `json:"scoped,omitempty"`
}

// RouteConflictError describes a rejected plan. Remaining is the subset a
// user can explicitly retry. Install always checks the system table again.
type RouteConflictError struct {
	Existing  []Route
	Remaining []netip.Prefix
}

func (e *RouteConflictError) Error() string {
	details := make([]string, 0, len(e.Existing))
	for _, r := range e.Existing {
		details = append(details, fmt.Sprintf("%s 已有路由（接口 %q，下一跳 %s）", r.Prefix, r.Interface, describeGateway(r.Gateway)))
	}
	return "nelan 不会覆盖已有路由，已保留原路由：" + strings.Join(details, "；")
}

// routesBackend is the platform-specific read and write layer over the
// operating system's routing table. Implementations identify routes by the
// exact prefix, interface and next hop, and never touch routes that differ.
type routesBackend interface {
	// Lookup returns every existing route with the given destination
	// prefix, on any interface and next hop.
	Lookup(ctx context.Context, prefix netip.Prefix) ([]Route, error)
	// Install adds one route to the system.
	Install(ctx context.Context, route Route) error
	// Remove deletes exactly the route matching prefix, interface and
	// next hop.
	Remove(ctx context.Context, route Route) error
}

// Routes installs and removes the system IPv4 routes that direct resource
// addresses to the TUN interface. The journal at journalPath records the
// routes Install wrote, so Remove or the next start after an abnormal exit
// can delete them again. Only routes that still equal the written values
// are removed, so routes the user or other software changed or replaced
// during the run are kept. A failed removal keeps the journal so the next
// start retries it.
type Routes struct {
	backend     routesBackend
	journalPath string
	mu          sync.Mutex
}

// A previous session's helper can still own the utun while a new instance
// starts. The ordinary user must not authorize deletion from a saved journal.
var errUTUNCleanupPending = errors.New("上次 TUN 的路由仍在使用，已保留恢复日志，请稍后重试")

// OpenRoutes builds the platform route controller and removes the routes
// left behind by the previous abnormal exit, if any. Platforms without
// system route support return an error.
func OpenRoutes(journalPath string) (*Routes, error) {
	backend, err := newRoutesBackend()
	if err != nil {
		return nil, err
	}
	return openRoutes(journalPath, backend)
}

func openRoutes(journalPath string, backend routesBackend) (*Routes, error) {
	r := &Routes{backend: backend, journalPath: journalPath}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := r.restore(ctx); err != nil && !errors.Is(err, errUTUNCleanupPending) {
		return nil, err
	}
	return r, nil
}

// Install directs the given IPv4 prefixes to interfaceName, one route at a
// time. An existing route for any planned prefix that differs from the plan
// is kept and the whole install is refused, so nelan never overwrites a
// route another program owns. A route that already equals the plan is
// reused and left in place on shutdown. The journal records each new route
// before installation, so a crash or failed installation can be recovered.
func (r *Routes) Install(ctx context.Context, interfaceName string, prefixes []netip.Prefix) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	routes, err := planRoutes(interfaceName, prefixes)
	if err != nil {
		return err
	}
	if _, found, err := readRoutesJournal(r.journalPath); err != nil {
		return err
	} else if found {
		return fmt.Errorf("存在未完成的路由恢复日志 %s，请先移除旧路由再安装新路由", r.journalPath)
	}
	toInstall, err := r.pending(ctx, routes)
	if err != nil {
		return err
	}
	entry := routesJournal{Version: journalVersion, Interface: interfaceName}
	for _, route := range toInstall {
		entry.Written = append(entry.Written, route)
		if err := writeRoutesJournal(r.journalPath, entry); err != nil {
			return r.rollback(ctx, fmt.Errorf("写入路由恢复日志失败：%w", err))
		}
		if err := retryWrite(ctx, func(ctx context.Context) error {
			return r.backend.Install(ctx, route)
		}); err != nil {
			return r.rollback(ctx, fmt.Errorf("安装路由 %s 失败：%w", route.Prefix, err))
		}
	}
	return nil
}

// pending also runs before a macOS authorization prompt. Always check again
// inside Install because the system table can change while the user decides.
func (r *Routes) pending(ctx context.Context, routes []Route) ([]Route, error) {
	var conflicts RouteConflictError
	var toInstall []Route
	for _, route := range routes {
		existing, err := r.backend.Lookup(ctx, route.Prefix)
		if err != nil {
			return nil, fmt.Errorf("读取前缀 %s 的现有路由失败：%w", route.Prefix, err)
		}
		if len(existing) == 0 {
			toInstall = append(toInstall, route)
		}
		blocked := false
		for _, cur := range existing {
			if cur != route {
				conflicts.Existing = append(conflicts.Existing, cur)
				blocked = true
			}
		}
		if !blocked {
			conflicts.Remaining = append(conflicts.Remaining, route.Prefix)
		}
	}
	if len(conflicts.Existing) > 0 {
		return nil, &conflicts
	}
	return toInstall, nil
}

// Remove deletes the routes a previous Install wrote. A route the user or
// another program changed or already removed is left alone. Safe to call
// when the routes were never installed; a failed removal keeps the journal
// so the next start retries.
func (r *Routes) Remove(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.restore(ctx)
}

// restore applies the journal: every written route that still equals the
// written values is removed. The journal is removed once nothing is left to
// remove; a failed restore keeps it so the next start retries.
func (r *Routes) restore(ctx context.Context) error {
	journal, found, err := readRoutesJournal(r.journalPath)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if journal.Version != journalVersion || validateInterfaceName(journal.Interface) != nil || len(journal.Written) == 0 {
		return fmt.Errorf("路由恢复日志 %s 内容无效，未做改动", r.journalPath)
	}
	for _, written := range journal.Written {
		if !validRoutePrefix(written.Prefix) || written.Prefix != written.Prefix.Masked() || written.Interface != journal.Interface || written.Gateway.IsValid() || written.Scoped {
			return fmt.Errorf("路由恢复日志 %s 含有无效条目", r.journalPath)
		}
	}
	var failed []string
	for _, written := range journal.Written {
		existing, err := r.backend.Lookup(ctx, written.Prefix)
		if err != nil {
			failed = append(failed, fmt.Sprintf("读取前缀 %s 的路由失败：%v", written.Prefix, err))
			continue
		}
		if !slices.Contains(existing, written) {
			continue // Removed, or changed by the user; leave whatever is there.
		}
		if err := retryWrite(ctx, func(ctx context.Context) error {
			return r.backend.Remove(ctx, written)
		}); err != nil {
			if errors.Is(err, errUTUNCleanupPending) {
				return err
			}
			failed = append(failed, fmt.Sprintf("移除路由 %s：%v", written.Prefix, err))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("移除 TUN 路由失败（%s），日志已保留，下次启动会重试", strings.Join(failed, "；"))
	}
	if err := os.Remove(r.journalPath); err != nil {
		return fmt.Errorf("路由已全部移除，但删除日志 %s 失败：%w", r.journalPath, err)
	}
	return nil
}

func (r *Routes) rollback(ctx context.Context, cause error) error {
	rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := r.restore(rollback); err != nil {
		return errors.Join(cause, err)
	}
	return fmt.Errorf("%w，已回滚", cause)
}

// planRoutes validates an install request and builds the routes it plans
// to write. Interface names must be plain system interface names; prefixes
// must be valid IPv4 prefixes, normalized to their masked form. Duplicate
// prefixes collapse into one route.
func planRoutes(interfaceName string, prefixes []netip.Prefix) ([]Route, error) {
	if err := validateInterfaceName(interfaceName); err != nil {
		return nil, err
	}
	return planPrefixes(interfaceName, prefixes)
}

func planPrefixes(interfaceName string, prefixes []netip.Prefix) ([]Route, error) {
	if len(prefixes) == 0 {
		return nil, errors.New("路由列表为空，没有可安装的路由")
	}
	routes := make([]Route, 0, len(prefixes))
	seen := make(map[netip.Prefix]bool, len(prefixes))
	for _, prefix := range prefixes {
		if !validRoutePrefix(prefix) {
			return nil, fmt.Errorf("路由前缀 %s 无效，仅支持非默认 IPv4 路由", prefix)
		}
		prefix = prefix.Masked()
		if seen[prefix] {
			continue
		}
		seen[prefix] = true
		routes = append(routes, Route{Prefix: prefix, Interface: interfaceName})
	}
	return routes, nil
}

func validRoutePrefix(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix.Addr().Is4() && prefix.Bits() > 0
}

// validateInterfaceName rejects names that cannot identify a system
// interface: empty, overlong, or carrying control characters or shell and
// path metacharacters. TUN interface names are system-generated (utunN on
// macOS, the adapter name on Windows), so this stays conservative.
func validateInterfaceName(name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("接口名不能为空")
	}
	if strings.HasPrefix(name, "-") {
		return fmt.Errorf("接口名 %q 含有非法字符", name)
	}
	if len(name) > 255 {
		return fmt.Errorf("接口名 %q 过长", name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("接口名 %q 含有非法字符", name)
		}
		switch r {
		case '/', '\\', ':', '*', '?', '"', '\'', '<', '>', '|':
			return fmt.Errorf("接口名 %q 含有非法字符", name)
		}
	}
	return nil
}

func describeGateway(gateway netip.Addr) string {
	if gateway.IsValid() {
		return gateway.String()
	}
	return "直连"
}

// routesJournal records what Install wrote, so a later Remove or the next
// start after an abnormal exit can delete exactly those routes.
type routesJournal struct {
	Version   int     `json:"version"`
	Interface string  `json:"interface"`
	Written   []Route `json:"written"`
}

func readRoutesJournal(path string) (routesJournal, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return routesJournal{}, false, nil
	}
	if err != nil {
		return routesJournal{}, false, fmt.Errorf("读取路由恢复日志失败：%w", err)
	}
	var j routesJournal
	if err := json.Unmarshal(data, &j); err != nil {
		return routesJournal{}, false, fmt.Errorf("路由恢复日志 %s 已损坏：%w", path, err)
	}
	return j, true, nil
}

// writeRoutesJournal replaces the journal atomically.
func writeRoutesJournal(path string, j routesJournal) error {
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, data)
}

// writeAtomicFile replaces the file at path atomically: data goes to a temp
// file in the same directory, is synced, then renamed over the target.
func writeAtomicFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".nelan-journal-*.json")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
