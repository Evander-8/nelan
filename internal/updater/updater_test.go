package updater

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo"
)

type fakeBackend struct {
	enabled  bool
	checkFn  func(context.Context) (*Release, error)
	relaunch func()
}

func (f *fakeBackend) Enabled() bool {
	return f.enabled
}

func (f *fakeBackend) Check(ctx context.Context) (*Release, error) {
	if f.checkFn != nil {
		return f.checkFn(ctx)
	}
	return nil, nil
}

func (f *fakeBackend) Relaunch() {
	if f.relaunch != nil {
		f.relaunch()
	}
}

func TestManagerDisabledBuild(t *testing.T) {
	mgr := NewManager(Options{
		CurrentVersion: "0.1.0",
		Backend:        &fakeBackend{enabled: false},
	})

	// Silent check on disabled build stays quietly in StatusIdle with no error.
	if err := mgr.CheckSilent(context.Background()); err != nil {
		t.Fatalf("CheckSilent on disabled build returned err=%v, want nil", err)
	}
	if st := mgr.State(); st.Status != StatusIdle || st.Error != "" {
		t.Fatalf("unexpected state after CheckSilent on disabled build: %+v", st)
	}

	// Manual check on disabled build reports StatusError and ErrUpdatesDisabled.
	err := mgr.Check(context.Background())
	if !errors.Is(err, mygo.ErrUpdatesDisabled) {
		t.Fatalf("Check on disabled build returned err=%v, want ErrUpdatesDisabled", err)
	}
	if st := mgr.State(); st.Status != StatusError || st.Error == "" || st.LastCheckSilent {
		t.Fatalf("unexpected state after manual Check on disabled build: %+v", st)
	}

	// Backend returning ErrUpdatesDisabled directly behaves identically.
	mgrErr := NewManager(Options{
		CurrentVersion: "0.1.0",
		Backend: &fakeBackend{
			enabled: true,
			checkFn: func(context.Context) (*Release, error) {
				return nil, mygo.ErrUpdatesDisabled
			},
		},
	})
	if err := mgrErr.CheckSilent(context.Background()); err != nil {
		t.Fatalf("CheckSilent with ErrUpdatesDisabled returned err=%v, want nil", err)
	}
	if st := mgrErr.State(); st.Status != StatusIdle || st.Error != "" {
		t.Fatalf("unexpected state after CheckSilent ErrUpdatesDisabled: %+v", st)
	}
	if err := mgrErr.Check(context.Background()); !errors.Is(err, mygo.ErrUpdatesDisabled) {
		t.Fatalf("Check with ErrUpdatesDisabled returned err=%v, want ErrUpdatesDisabled", err)
	}
	if st := mgrErr.State(); st.Status != StatusError || st.Error == "" || st.LastCheckSilent {
		t.Fatalf("unexpected state after Check ErrUpdatesDisabled: %+v", st)
	}
}

func TestManagerUpToDateAndCheckErrors(t *testing.T) {
	mgrUp := NewManager(Options{
		CurrentVersion: "v0.3.0",
		Backend: &fakeBackend{
			enabled: true,
			checkFn: func(context.Context) (*Release, error) {
				return nil, nil
			},
		},
	})
	if err := mgrUp.CheckSilent(context.Background()); err != nil {
		t.Fatalf("CheckSilent up-to-date failed: %v", err)
	}
	if st := mgrUp.State(); st.Status != StatusUpToDate || st.LatestVersion != "0.3.0" || st.Installed || !st.LastCheckSilent {
		t.Fatalf("unexpected up-to-date state: %+v", st)
	}

	// Subsequent check error when no pending release exists must clear LatestVersion so badge stays hidden.
	mgrFail := NewManager(Options{
		CurrentVersion: "0.3.0",
		Backend: &fakeBackend{
			enabled: true,
			checkFn: func(context.Context) (*Release, error) {
				return nil, errors.New("network timeout")
			},
		},
	})
	if err := mgrFail.CheckSilent(context.Background()); err == nil {
		t.Fatal("expected silent check error")
	}
	if st := mgrFail.State(); st.Status != StatusError || !st.LastCheckSilent || st.Error == "" || st.LatestVersion != "" {
		t.Fatalf("unexpected silent error state: %+v", st)
	}
}

func TestManagerLifecycleWithDeltaFallbackAndRelaunch(t *testing.T) {
	releaseDate := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	var backendRelaunched, onRelaunchCalled atomic.Bool
	var logged []string
	var logMu sync.Mutex

	mgr := NewManager(Options{
		CurrentVersion: "0.1.0",
		Backend: &fakeBackend{
			enabled: true,
			checkFn: func(context.Context) (*Release, error) {
				return &Release{
					Version: "v0.2.0",
					Notes:   "Bug fixes and improvements",
					Date:    releaseDate,
					Install: func(_ context.Context, progress func(downloaded, total int64)) error {
						// Simulate delta download up to 60%, then delta failure falling back to full archive.
						progress(30, 100)
						progress(60, 100)
						progress(10, 1000)
						progress(500, 1000)
						progress(1000, 1000)
						return nil
					},
				}, nil
			},
			relaunch: func() { backendRelaunched.Store(true) },
		},
		OnRelaunch: func() { onRelaunchCalled.Store(true) },
		Logger: func(lvl, msg string) {
			logMu.Lock()
			logged = append(logged, lvl+":"+msg)
			logMu.Unlock()
		},
	})

	ch1, unsub1 := mgr.Subscribe()
	ch2, unsub2 := mgr.Subscribe()
	defer unsub1()
	defer unsub2()

	if err := mgr.Check(context.Background()); err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	for i, ch := range []<-chan struct{}{ch1, ch2} {
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatalf("subscriber %d did not receive Check notification", i+1)
		}
	}
	// Idempotent unsubscribe.
	unsub2()
	unsub2()

	st := mgr.State()
	if st.Status != StatusAvailable || st.LatestVersion != "0.2.0" || st.ReleaseNotes != "Bug fixes and improvements" || !st.ReleaseDate.Equal(releaseDate) || st.Installed {
		t.Fatalf("unexpected state after Check: %+v", st)
	}

	// InstallAndRestart before Download must fail.
	if err := mgr.InstallAndRestart(context.Background()); err == nil {
		t.Fatal("expected InstallAndRestart before Download to fail")
	}

	// Observe progress transitions including delta->full fallback reset.
	var mu sync.Mutex
	var seenProgress []float32
	stepObserved := make(chan struct{}, 16)
	progressGate := make(chan struct{})
	var gateOnce sync.Once

	mgr.opts.Backend = &fakeBackend{
		enabled: true,
		checkFn: func(context.Context) (*Release, error) {
			return &Release{
				Version: "v0.2.0",
				Notes:   "Bug fixes and improvements",
				Date:    releaseDate,
				Install: func(_ context.Context, progress func(downloaded, total int64)) error {
					// Simulate delta download up to 60%, then delta failure falling back to full archive.
					for _, step := range [][2]int64{{30, 100}, {60, 100}, {10, 1000}, {500, 1000}} {
						progress(step[0], step[1])
						select {
						case <-stepObserved:
						case <-time.After(time.Second):
						}
					}
					gateOnce.Do(func() { close(progressGate) })
					progress(1000, 1000)
					return nil
				},
			}, nil
		},
		relaunch: func() { backendRelaunched.Store(true) },
	}
	// Refresh pending release with gated Install while preserving Ready/Available state test flow.
	if err := mgr.Check(context.Background()); err != nil {
		t.Fatalf("re-Check before Download failed: %v", err)
	}
	// Drain ch1 from the re-Check above.
	select {
	case <-ch1:
	default:
	}

	doneObserve := make(chan struct{})
	go func() {
		defer close(doneObserve)
		for {
			select {
			case <-ch1:
				s := mgr.State()
				if s.Status == StatusDownloading {
					mu.Lock()
					if s.Progress > 0 {
						seenProgress = append(seenProgress, s.Progress)
						select {
						case stepObserved <- struct{}{}:
						default:
						}
					}
					mu.Unlock()
				}
				if s.Status == StatusReady {
					return
				}
			case <-time.After(3 * time.Second):
				return
			}
		}
	}()

	if err := mgr.Download(context.Background()); err != nil {
		t.Fatalf("Download failed: %v", err)
	}
	<-progressGate
	<-doneObserve

	mu.Lock()
	sawDrop := false
	for i := 1; i < len(seenProgress); i++ {
		if seenProgress[i] < seenProgress[i-1] {
			sawDrop = true
			break
		}
	}
	progLen := len(seenProgress)
	mu.Unlock()
	if progLen == 0 || !sawDrop {
		t.Fatalf("expected live progress including delta->full fallback reset, got %v", seenProgress)
	}

	ready := mgr.State()
	if ready.Status != StatusReady || !ready.Installed || ready.Progress != 1 || ready.Error != "" {
		t.Fatalf("unexpected ready state: %+v", ready)
	}

	// Subsequent Check for same version preserves StatusReady & Installed=true.
	if err := mgr.Check(context.Background()); err != nil {
		t.Fatalf("re-Check failed: %v", err)
	}
	if stAfter := mgr.State(); stAfter.Status != StatusReady || !stAfter.Installed {
		t.Fatalf("re-Check should preserve StatusReady & Installed=true: %+v", stAfter)
	}

	if err := mgr.InstallAndRestart(context.Background()); err != nil {
		t.Fatalf("InstallAndRestart failed: %v", err)
	}
	if !onRelaunchCalled.Load() || backendRelaunched.Load() {
		t.Fatalf("expected OnRelaunch hook to be invoked: onRelaunch=%v backend=%v", onRelaunchCalled.Load(), backendRelaunched.Load())
	}
	if stInstall := mgr.State(); stInstall.Status != StatusInstalling {
		t.Fatalf("expected StatusInstalling after InstallAndRestart, got %+v", stInstall)
	}

	logMu.Lock()
	hasLogs := len(logged) > 0
	logMu.Unlock()
	if !hasLogs {
		t.Fatal("expected logger to record lifecycle events")
	}
}

func TestManagerDownloadErrorPreservesPendingForRetry(t *testing.T) {
	var failFirst atomic.Bool
	failFirst.Store(true)
	var relaunched atomic.Bool

	mgr := NewManager(Options{
		CurrentVersion: "0.1.0",
		Backend: &fakeBackend{
			enabled: true,
			checkFn: func(context.Context) (*Release, error) {
				return &Release{
					Version: "0.2.0",
					Install: func(_ context.Context, progress func(downloaded, total int64)) error {
						progress(50, 100)
						if failFirst.Swap(false) {
							return errors.New("signature verification failed")
						}
						progress(100, 100)
						return nil
					},
				}, nil
			},
			relaunch: func() { relaunched.Store(true) },
		},
	})

	if err := mgr.Check(context.Background()); err != nil {
		t.Fatalf("Check failed: %v", err)
	}

	// First Download fails -> StatusError, preserves LatestVersion & pending release.
	if err := mgr.Download(context.Background()); err == nil {
		t.Fatal("expected first Download to fail")
	}
	stErr := mgr.State()
	if stErr.Status != StatusError || stErr.LatestVersion != "0.2.0" || stErr.Installed || stErr.Error == "" {
		t.Fatalf("unexpected state after Download failure: %+v", stErr)
	}

	// Retry Download succeeds -> StatusReady -> InstallAndRestart calls Backend.Relaunch.
	if err := mgr.Download(context.Background()); err != nil {
		t.Fatalf("retry Download failed: %v", err)
	}
	stReady := mgr.State()
	if stReady.Status != StatusReady || !stReady.Installed || stReady.Progress != 1 || stReady.Error != "" {
		t.Fatalf("unexpected state after retry Download: %+v", stReady)
	}

	if err := mgr.InstallAndRestart(context.Background()); err != nil {
		t.Fatalf("InstallAndRestart failed: %v", err)
	}
	if !relaunched.Load() {
		t.Fatal("expected Backend.Relaunch() to be called when OnRelaunch is nil")
	}
}

func TestReadyUpdateSurvivesRecheckAndCanceledRestart(t *testing.T) {
	restarts := 0
	backend := &fakeBackend{enabled: true, relaunch: func() { restarts++ }}
	backend.checkFn = func(context.Context) (*Release, error) {
		return &Release{Version: "1.2.3", Install: func(context.Context, func(int64, int64)) error {
			return nil
		}}, nil
	}
	mgr := NewManager(Options{Backend: backend})
	if err := mgr.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Download(t.Context()); err != nil {
		t.Fatal(err)
	}
	backend.checkFn = nil
	if err := mgr.CheckSilent(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := mgr.State(); !st.Installed || st.Status != StatusReady || st.LatestVersion != "1.2.3" {
		t.Fatalf("check lost the installed update: %+v", st)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := mgr.InstallAndRestart(ctx); !errors.Is(err, context.Canceled) || restarts != 0 || mgr.State().Status != StatusReady {
		t.Fatalf("canceled restart = %v, restarts = %d", err, restarts)
	}
	if err := mgr.InstallAndRestart(t.Context()); err != nil || restarts != 1 {
		t.Fatalf("restart = %v, restarts = %d", err, restarts)
	}
	mgr.RestartCanceled()
	if st := mgr.State(); st.Status != StatusReady || !st.Installed {
		t.Fatalf("vetoed quit left the app stuck restarting: %+v", st)
	}
	if err := mgr.InstallAndRestart(t.Context()); err != nil || restarts != 2 {
		t.Fatalf("restart retry = %v, restarts = %d", err, restarts)
	}
}

func TestDisabledSilentCheckDropsStaleRelease(t *testing.T) {
	backend := &fakeBackend{enabled: true, checkFn: func(context.Context) (*Release, error) {
		return &Release{Version: "1.2.3", Notes: "release notes", Install: func(context.Context, func(int64, int64)) error {
			t.Error("disabled updater ran a stale installer")
			return nil
		}}, nil
	}}
	mgr := NewManager(Options{Backend: backend})
	if err := mgr.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	backend.enabled = false
	if err := mgr.CheckSilent(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := mgr.State(); st.Status != StatusIdle || st.LatestVersion != "" || st.ReleaseNotes != "" {
		t.Errorf("stale release in idle state: %+v", st)
	}
	if err := mgr.Download(t.Context()); err == nil {
		t.Fatal("disabled updater still allowed a download")
	}
}

func TestDownloadRetryIgnoresLateProgress(t *testing.T) {
	var stale func(int64, int64)
	var mgr *Manager
	backend := &fakeBackend{enabled: true}
	backend.checkFn = func(context.Context) (*Release, error) {
		return &Release{Version: "1.2.3", Install: func(_ context.Context, progress func(int64, int64)) error {
			if stale == nil {
				stale = progress
				return errors.New("interrupted")
			}
			progress(1, 10)
			stale(99, 100)
			if st := mgr.State(); st.DownloadedBytes != 1 || st.TotalBytes != 10 {
				t.Errorf("old callback overwrote retry progress: %+v", st)
			}
			return nil
		}}, nil
	}
	mgr = NewManager(Options{Backend: backend})
	if err := mgr.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Download(t.Context()); err == nil {
		t.Fatal("first attempt should fail")
	}
	if err := mgr.Download(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestManagerConcurrentSubscribeFanOut(t *testing.T) {
	mgr := NewManager(Options{
		CurrentVersion: "0.1.0",
		Backend: &fakeBackend{
			enabled: true,
			checkFn: func(context.Context) (*Release, error) {
				return &Release{
					Version: "0.2.0",
					Install: func(context.Context, func(int64, int64)) error { return nil },
				}, nil
			},
		},
	})

	const numSubs = 8
	chans := make([]<-chan struct{}, numSubs)
	unsubs := make([]func(), numSubs)
	for i := range numSubs {
		chans[i], unsubs[i] = mgr.Subscribe()
	}
	defer func() {
		for _, u := range unsubs {
			u()
		}
	}()

	var wg sync.WaitGroup
	for i := range numSubs {
		wg.Add(1)
		go func(ch <-chan struct{}) {
			defer wg.Done()
			select {
			case <-ch:
			case <-time.After(2 * time.Second):
				t.Errorf("subscriber timed out waiting for Check notification")
			}
		}(chans[i])
	}

	if err := mgr.Check(context.Background()); err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	wg.Wait()
}

func TestManagerCheckFailsOnMissingMLDSA65Signature(t *testing.T) {
	missingPQSigErr := errors.New("the update has no ml-dsa-65 signature as the archive of 0.2.0 for windows-amd64")

	for _, tc := range []struct {
		name   string
		silent bool
	}{
		{name: "manual Check", silent: false},
		{name: "silent CheckSilent", silent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logged []string
			mgr := NewManager(Options{
				CurrentVersion: "0.1.0",
				Backend: &fakeBackend{
					enabled: true,
					checkFn: func(context.Context) (*Release, error) {
						return nil, missingPQSigErr
					},
				},
				Logger: func(lvl, msg string) {
					logged = append(logged, lvl+":"+msg)
				},
			})

			var err error
			if tc.silent {
				err = mgr.CheckSilent(context.Background())
			} else {
				err = mgr.Check(context.Background())
			}
			if !errors.Is(err, missingPQSigErr) {
				t.Fatalf("err=%v, want %v", err, missingPQSigErr)
			}

			st := mgr.State()
			if st.Status != StatusError || st.LatestVersion != "" || st.Installed || st.LastCheckSilent != tc.silent {
				t.Fatalf("unexpected state after missing ml-dsa-65 signature: %+v", st)
			}
			if !strings.Contains(st.Error, "ml-dsa-65") {
				t.Fatalf("expected error message to mention ml-dsa-65, got %q", st.Error)
			}
			if tc.silent && len(logged) != 0 {
				t.Fatalf("expected silent check failure not to emit WARN log, got %v", logged)
			}
			if !tc.silent && len(logged) == 0 {
				t.Fatal("expected manual check failure to emit WARN log")
			}
		})
	}
}

func TestManagerDownloadFailsOnInvalidMLDSA65SignatureAndPreservesRetry(t *testing.T) {
	invalidPQSigErr := errors.New("the update is not signed with the app's ml-dsa-65 key as the archive of 0.2.0 for windows-amd64")
	var failFirst atomic.Bool
	failFirst.Store(true)

	mgr := NewManager(Options{
		CurrentVersion: "0.1.0",
		Backend: &fakeBackend{
			enabled: true,
			checkFn: func(context.Context) (*Release, error) {
				return &Release{
					Version: "0.2.0",
					Install: func(_ context.Context, progress func(downloaded, total int64)) error {
						progress(100, 200)
						if failFirst.Swap(false) {
							return invalidPQSigErr
						}
						progress(200, 200)
						return nil
					},
				}, nil
			},
		},
	})

	if err := mgr.Check(context.Background()); err != nil {
		t.Fatalf("Check failed: %v", err)
	}

	err := mgr.Download(context.Background())
	if !errors.Is(err, invalidPQSigErr) {
		t.Fatalf("first Download err=%v, want %v", err, invalidPQSigErr)
	}

	stErr := mgr.State()
	if stErr.Status != StatusError || stErr.LatestVersion != "0.2.0" || stErr.Installed || stErr.Progress != 0 || stErr.DownloadedBytes != 0 {
		t.Fatalf("unexpected state after invalid ml-dsa-65 signature: %+v", stErr)
	}
	if !strings.Contains(stErr.Error, "ml-dsa-65") {
		t.Fatalf("expected download error to mention ml-dsa-65, got %q", stErr.Error)
	}

	// Retry Download succeeds once a validly signed release archive is served.
	if err := mgr.Download(context.Background()); err != nil {
		t.Fatalf("retry Download failed: %v", err)
	}
	stReady := mgr.State()
	if stReady.Status != StatusReady || stReady.LatestVersion != "0.2.0" || !stReady.Installed || stReady.Progress != 1 || stReady.Error != "" {
		t.Fatalf("unexpected state after retry Download: %+v", stReady)
	}
}
