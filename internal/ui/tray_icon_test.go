package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"nelan/internal/app"
	"nelan/internal/store"
)

func TestTrayIconPreference(t *testing.T) {
	const title = "单色托盘图标"
	for _, tc := range []string{"switch", "no tray option", "native failure", "save failure"} {
		t.Run(tc, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			initial := tc != "switch"
			if initial {
				if err := store.Save(path, store.Config{Version: 1, MonochromeTray: true}); err != nil {
					t.Fatal(err)
				}
			}
			s, err := app.Open(path, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if tc == "save failure" {
				if err := os.Rename(path, path+".saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			native, calls := initial, 0
			var opts NetworkOptions
			if tc != "no tray option" {
				opts.SetTrayIcon = func(on bool) error {
					calls++
					if tc == "native failure" {
						return errors.New("tray unavailable")
					}
					native = on
					return nil
				}
			}
			tt := ui.NewTester(View(s, "", opts), 1080, 960)
			defer tt.Close()
			defer assertCleanUI(t, tt)
			tt.Key(ui.Cmd, ui.Key5)
			tt.Advance(300 * time.Millisecond)
			sw, ok := tt.AccessByRole(ui.RoleSwitch, title)
			if tc == "no tray option" {
				if ok || tt.HasText(title) {
					t.Fatal("unexpected tray switch")
				}
				return
			}
			if !ok || sw.Checked != initial || calls != 0 {
				t.Fatalf("unexpected initial switch: %+v", sw)
			}
			for _, want := range []bool{true, false} {
				tt.ClickAt(sw.Bounds.Center())
				tt.Advance(250 * time.Millisecond)
				sw, ok = tt.AccessByRole(ui.RoleSwitch, title)
				if !ok || sw.Checked != want || native != want || s.MonochromeTray() != want {
					t.Fatalf("want %t, UI=%t tray=%t saved=%t", want, sw.Checked, native, s.MonochromeTray())
				}
				if tc != "save failure" {
					cfg, err := store.Load(path)
					if err != nil || cfg.MonochromeTray != want {
						t.Fatalf("disk preference=%t, err=%v", cfg.MonochromeTray, err)
					}
				}
				if tc != "switch" {
					break
				}
			}
			if (tc == "native failure" && calls != 1) || (tc != "native failure" && calls != 2) {
				t.Fatalf("unexpected icon updates: %d", calls)
			}
		})
	}
}
