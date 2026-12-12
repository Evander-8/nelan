package updater

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
)

const (
	// DefaultVersion is the fallback version when the executable has no embedded version.
	DefaultVersion = "0.1.0"

	errUpdatesDisabledMessage = "当前构建不支持自动更新（仅正式安装包且目录可写时可用）"
)

// Status represents the lifecycle state of the in-app updater.
type Status string

const (
	StatusIdle        Status = "idle"
	StatusChecking    Status = "checking"
	StatusUpToDate    Status = "up_to_date"
	StatusAvailable   Status = "available"
	StatusDownloading Status = "downloading"
	StatusReady       Status = "ready"
	StatusInstalling  Status = "installing"
	StatusError       Status = "error"
)

// Release describes a newer version returned by Backend.Check.
type Release struct {
	Version string
	Notes   string
	Date    time.Time
	Install func(ctx context.Context, progress func(downloaded, total int64)) error
}

// Backend abstracts official mygo.Updater and mygo.App.Relaunch for deterministic testing.
type Backend interface {
	Enabled() bool
	Check(ctx context.Context) (*Release, error)
	Relaunch()
}

type mygoBackend struct {
	onRelaunch func()
}

func (b mygoBackend) Enabled() bool {
	return mygo.Updater.Enabled()
}

func (b mygoBackend) Check(ctx context.Context) (*Release, error) {
	up, err := mygo.Updater.Check(ctx)
	if err != nil {
		return nil, err
	}
	if up == nil {
		return nil, nil
	}
	return &Release{
		Version: up.Version,
		Notes:   up.Notes,
		Date:    up.Date,
		Install: up.Install,
	}, nil
}

func (b mygoBackend) Relaunch() {
	if b.onRelaunch != nil {
		b.onRelaunch()
		return
	}
	mygo.App.Relaunch()
}

// State is a snapshot of the updater's current version, release info, download progress, and error state.
type State struct {
	CurrentVersion  string
	Status          Status
	LatestVersion   string
	ReleaseNotes    string
	ReleaseDate     time.Time
	DownloadedBytes int64
	TotalBytes      int64
	Progress        float32
	Installed       bool
	Error           string
	LastCheckSilent bool
}

// Options configures a Manager instance.
type Options struct {
	CurrentVersion string
	Backend        Backend
	OnRelaunch     func()
	Logger         func(level string, msg string)
}

// Manager coordinates checking, downloading/staging, and relaunching updates
// on top of official mygo.Updater with multi-subscriber UI notifications.
type Manager struct {
	mu          sync.Mutex
	opts        Options
	state       State
	pending     *Release
	subscribers map[chan struct{}]struct{}
}

// NewManager creates an updater Manager with sensible defaults for missing options.
func NewManager(opts Options) *Manager {
	ver := normalizeVersion(opts.CurrentVersion)
	if ver == "" {
		ver = DefaultVersion
	}
	if opts.Backend == nil {
		opts.Backend = mygoBackend{onRelaunch: opts.OnRelaunch}
	}

	return &Manager{
		opts: opts,
		state: State{
			CurrentVersion: ver,
			Status:         StatusIdle,
		},
		subscribers: make(map[chan struct{}]struct{}),
	}
}

// State returns the latest updater state snapshot.
func (m *Manager) State() State {
	if m == nil {
		return State{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// Subscribe registers an independent buffered notification channel and an
// idempotent unsubscribe function.
func (m *Manager) Subscribe() (<-chan struct{}, func()) {
	if m == nil {
		return nil, func() {}
	}
	ch := make(chan struct{}, 1)
	m.mu.Lock()
	if m.subscribers == nil {
		m.subscribers = make(map[chan struct{}]struct{})
	}
	m.subscribers[ch] = struct{}{}
	m.mu.Unlock()

	var once sync.Once
	return ch, func() {
		once.Do(func() {
			m.mu.Lock()
			delete(m.subscribers, ch)
			m.mu.Unlock()
		})
	}
}

func (m *Manager) notifyLocked() {
	for ch := range m.subscribers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) logf(level, format string, args ...any) {
	if m.opts.Logger != nil {
		m.opts.Logger(level, fmt.Sprintf(format, args...))
	}
}

// Check queries the configured update backend and reports availability.
func (m *Manager) Check(ctx context.Context) error {
	return m.check(ctx, false)
}

// CheckSilent performs a background startup update check without triggering
// non-actionable UI errors or up-to-date toasts.
func (m *Manager) CheckSilent(ctx context.Context) error {
	return m.check(ctx, true)
}

func (m *Manager) check(ctx context.Context, silent bool) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	switch m.state.Status {
	case StatusChecking, StatusDownloading, StatusInstalling:
		m.mu.Unlock()
		return nil
	}
	backend := m.opts.Backend
	currentVer := m.state.CurrentVersion
	m.mu.Unlock()

	if !backend.Enabled() {
		return m.handleUpdatesDisabled(silent)
	}

	m.mu.Lock()
	switch m.state.Status {
	case StatusChecking, StatusDownloading, StatusInstalling:
		m.mu.Unlock()
		return nil
	}
	m.state.Status = StatusChecking
	m.state.Error = ""
	m.state.LastCheckSilent = silent
	m.notifyLocked()
	m.mu.Unlock()

	rel, err := backend.Check(ctx)
	if err != nil {
		if errors.Is(err, mygo.ErrUpdatesDisabled) {
			return m.handleUpdatesDisabled(silent)
		}
		m.setCheckError(fmt.Errorf("检查更新失败：%w", err), silent)
		return err
	}

	if rel == nil {
		m.mu.Lock()
		m.pending = nil
		m.state.Status = StatusUpToDate
		m.state.LatestVersion = currentVer
		m.state.ReleaseNotes = ""
		m.state.ReleaseDate = time.Time{}
		m.state.DownloadedBytes = 0
		m.state.TotalBytes = 0
		m.state.Progress = 0
		m.state.Installed = false
		m.state.Error = ""
		m.state.LastCheckSilent = silent
		m.notifyLocked()
		m.mu.Unlock()
		m.logf("INFO", "当前已是最新版本 v%s", currentVer)
		return nil
	}

	latestVer := normalizeVersion(rel.Version)
	if latestVer == "" {
		err := errors.New("检查更新失败：远程版本标签为空")
		m.setCheckError(err, silent)
		return err
	}

	m.mu.Lock()
	sameReady := m.state.Installed && m.state.LatestVersion == latestVer
	if !sameReady {
		m.pending = rel
		m.state.Status = StatusAvailable
		m.state.DownloadedBytes = 0
		m.state.TotalBytes = 0
		m.state.Progress = 0
		m.state.Installed = false
	} else {
		m.state.Status = StatusReady
	}
	m.state.LatestVersion = latestVer
	m.state.ReleaseNotes = rel.Notes
	m.state.ReleaseDate = rel.Date
	m.state.Error = ""
	m.state.LastCheckSilent = silent
	m.notifyLocked()
	m.mu.Unlock()

	m.logf("INFO", "发现新版本 v%s", latestVer)
	return nil
}

func (m *Manager) handleUpdatesDisabled(silent bool) error {
	if silent {
		m.mu.Lock()
		if m.state.Status != StatusIdle || m.state.Error != "" || !m.state.LastCheckSilent {
			m.state.Status = StatusIdle
			m.state.Error = ""
			m.state.LastCheckSilent = true
			m.notifyLocked()
		}
		m.mu.Unlock()
		return nil
	}

	m.mu.Lock()
	m.pending = nil
	m.state.Status = StatusError
	m.state.LatestVersion = ""
	m.state.Installed = false
	m.state.Error = errUpdatesDisabledMessage
	m.state.LastCheckSilent = false
	m.notifyLocked()
	m.mu.Unlock()
	m.logf("WARN", "%s", errUpdatesDisabledMessage)
	return mygo.ErrUpdatesDisabled
}

func (m *Manager) setCheckError(err error, silent bool) {
	m.mu.Lock()
	m.state.Status = StatusError
	if m.pending == nil && !m.state.Installed {
		m.state.LatestVersion = ""
	}
	m.state.Error = err.Error()
	m.state.LastCheckSilent = silent
	m.notifyLocked()
	m.mu.Unlock()
	if !silent {
		m.logf("WARN", "%v", err)
	}
}

// Download invokes the release's official Install hook with live progress reporting,
// verifying the update signature and staging/replacing the app files on disk.
func (m *Manager) Download(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	switch m.state.Status {
	case StatusChecking, StatusDownloading, StatusInstalling:
		m.mu.Unlock()
		return nil
	}
	if m.state.Installed {
		m.mu.Unlock()
		return nil
	}
	if m.pending == nil || m.pending.Install == nil {
		m.mu.Unlock()
		return errors.New("没有可下载的更新")
	}

	rel := m.pending
	ver := normalizeVersion(rel.Version)
	m.state.Status = StatusDownloading
	m.state.DownloadedBytes = 0
	m.state.TotalBytes = 0
	m.state.Progress = 0
	m.state.Installed = false
	m.state.Error = ""
	m.state.LastCheckSilent = false
	m.notifyLocked()
	m.mu.Unlock()

	var (
		progMu     sync.Mutex
		lastProg   float32 = -1
		lastTotal  int64   = -1
		lastNotify time.Time
	)

	progress := func(downloaded, total int64) {
		if downloaded < 0 {
			downloaded = 0
		}
		var prog float32
		if total > 0 {
			prog = float32(downloaded) / float32(total)
			if prog < 0 {
				prog = 0
			}
			if prog > 1 {
				prog = 1
			}
		}

		progMu.Lock()
		now := time.Now()
		// Official mygo.Updater falls back from delta to full archive when delta patching fails,
		// resetting downloaded bytes and changing total; reset progress smoothly on that transition.
		reset := (lastTotal > 0 && total != lastTotal) || prog < lastProg
		completed := total > 0 && downloaded >= total && lastProg < 1
		shouldNotify := reset || completed || prog-lastProg >= 0.01 || lastNotify.IsZero() || now.Sub(lastNotify) >= 80*time.Millisecond
		if shouldNotify {
			lastProg = prog
			lastTotal = total
			lastNotify = now
		}
		progMu.Unlock()

		if !shouldNotify {
			return
		}

		m.mu.Lock()
		if m.state.Status == StatusDownloading {
			m.state.DownloadedBytes = downloaded
			m.state.TotalBytes = total
			m.state.Progress = prog
			m.notifyLocked()
		}
		m.mu.Unlock()
	}

	if err := rel.Install(ctx, progress); err != nil {
		m.mu.Lock()
		m.state.Status = StatusError
		m.state.Error = fmt.Sprintf("下载更新失败：%v", err)
		m.state.Progress = 0
		m.state.DownloadedBytes = 0
		m.state.Installed = false
		m.state.LastCheckSilent = false
		m.notifyLocked()
		m.mu.Unlock()
		m.logf("WARN", "下载更新 v%s 失败：%v", ver, err)
		return err
	}

	m.mu.Lock()
	if m.state.TotalBytes <= 0 && m.state.DownloadedBytes > 0 {
		m.state.TotalBytes = m.state.DownloadedBytes
	}
	m.state.Status = StatusReady
	m.state.Progress = 1
	m.state.Installed = true
	m.state.Error = ""
	m.state.LastCheckSilent = false
	m.notifyLocked()
	m.mu.Unlock()

	m.logf("INFO", "更新 v%s 下载并安装就绪，重启后生效", ver)
	return nil
}

// InstallAndRestart relaunches the application into the already-installed update.
func (m *Manager) InstallAndRestart(_ context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.state.Status == StatusInstalling {
		m.mu.Unlock()
		return nil
	}
	if !m.state.Installed {
		m.mu.Unlock()
		return errors.New("更新尚未安装就绪")
	}
	ver := m.state.LatestVersion
	m.state.Status = StatusInstalling
	m.state.Error = ""
	m.state.LastCheckSilent = false
	m.notifyLocked()
	onRelaunch := m.opts.OnRelaunch
	backend := m.opts.Backend
	m.mu.Unlock()

	m.logf("INFO", "正在重启以应用更新 v%s", ver)
	if onRelaunch != nil {
		onRelaunch()
	} else {
		backend.Relaunch()
	}
	return nil
}

func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return v
}
