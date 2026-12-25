package app_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nelan/internal/app"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

type failingSPAStore struct {
	*memorySecrets
	rejectWrite bool
}

func (s *failingSPAStore) Delete(key string) error {
	if s.rejectWrite && strings.HasSuffix(key, ".spa") {
		return errors.New("cannot clear SPA")
	}
	return s.memorySecrets.Delete(key)
}

func (s *failingSPAStore) Set(key string, value []byte) error {
	if s.rejectWrite && strings.HasSuffix(key, ".spa") {
		return errors.New("cannot update SPA")
	}
	return s.memorySecrets.Set(key, value)
}

func TestSPAWriteFailureKeepsOriginalProfileAndCredentials(t *testing.T) {
	secrets := &failingSPAStore{memorySecrets: newMemorySecrets()}
	path := filepath.Join(t.TempDir(), "config.json")
	s, err := app.Open(path, secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := store.Profile{ID: "a", Name: "office", Gateway: "https://original.example.org", Remember: true}
	const code = "fc14116030915409"
	if err := s.SaveProfileWithCredentials(p, "saved", code, false); err != nil {
		t.Fatal(err)
	}
	secrets.rejectWrite = true
	changed := p
	changed.Gateway = "https://replacement.example.org"
	for _, attempt := range []func() error{
		func() error { return s.SaveProfile(changed) },
		func() error { return s.SaveProfileWithCredentials(changed, "", "another-code", false) },
		func() error { return s.SaveProfileWithCredentials(p, "", "", true) },
		func() error { return s.DeleteProfile(p.ID) },
	} {
		if err := attempt(); err == nil {
			t.Error("SPA write error was ignored")
		}
		cfg, err := store.Load(path)
		if err != nil || len(cfg.Profiles) != 1 || cfg.Profiles[0].Gateway != p.Gateway {
			t.Fatal("a failed SPA update changed the persisted profile")
		}
		if !s.HasSavedPassword(p.ID) || s.SavedSPA(p.ID) != code {
			t.Fatal("a failed SPA update discarded the original credentials")
		}
	}
}

func TestProfileSPACredentialsPersistAndReachVPN(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	secrets := newMemorySecrets()
	settingsCh := make(chan vpn.Settings, 8)
	service, err := app.Open(cfgPath, secrets, func(_ context.Context, settings vpn.Settings, _ func(context.Context, vpn.Challenge) (vpn.Answer, error)) (app.Session, error) {
		settingsCh <- settings
		return echoGateway{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	profile := store.Profile{ID: "A", Name: "Corp", Gateway: "vpn.example.org", Method: "auth/psw", Username: "alice", Remember: true}
	if err := service.SaveProfileWithCredentials(profile, "pw", "j7vU-uv2V-GrJu", false); err != nil {
		t.Fatalf("SaveProfileWithCredentials: %v", err)
	}
	if !service.HasSavedSPA("A") || service.SavedSPA("A") != "j7vU-uv2V-GrJu" {
		t.Fatalf("SPA code was not saved: has=%v value=%q", service.HasSavedSPA("A"), service.SavedSPA("A"))
	}
	if err := service.SaveProfileWithCredentials(profile, "", "bad", false); err == nil {
		t.Fatal("expected invalid SPA code to be rejected")
	}

	if err := service.Connect("A", ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for {
		if service.State().Profiles[0].Status == app.Online {
			break
		}
		select {
		case <-service.Changes():
		case <-deadline:
			t.Fatal("profile did not come online")
		}
	}
	select {
	case settings := <-settingsCh:
		if settings.SPA != "j7vU-uv2V-GrJu" {
			t.Fatalf("vpn.Settings.SPA = %q", settings.SPA)
		}
		if settings.AutoCaptureBrowser {
			t.Fatal("SPA profile must not enable browser auto-capture")
		}
	case <-time.After(time.Second):
		t.Fatal("connector was not called")
	}
	if err := service.Disconnect("A", false); err != nil {
		t.Fatal(err)
	}

	// Changing the spelling of the same authority preserves its credentials.
	profile.Name = "Corp 2"
	profile.Gateway = "https://VPN.example.org:443/"
	if err := service.SaveProfileWithCredentials(profile, "", "", false); err != nil {
		t.Fatal(err)
	}
	if service.SavedSPA("A") != "j7vU-uv2V-GrJu" || !service.HasSavedPassword("A") {
		t.Fatal("equivalent HTTPS addresses must retain the saved credentials")
	}

	// Changing the gateway with an empty code invalidates the old code.
	profile.Gateway = "vpn2.example.org"
	if err := service.SaveProfileWithCredentials(profile, "", "", false); err != nil {
		t.Fatal(err)
	}
	if service.HasSavedSPA("A") {
		t.Fatal("SPA code should be cleared when gateway changes")
	}

	// Explicit clear removes the saved code.
	if err := service.SaveProfileWithCredentials(profile, "", "fc14116030915409", false); err != nil {
		t.Fatal(err)
	}
	if service.SavedSPA("A") != "fc14116030915409" {
		t.Fatal("shared SPA code was not saved")
	}
	if err := service.SaveProfileWithCredentials(profile, "", "", true); err != nil {
		t.Fatal(err)
	}
	if service.HasSavedSPA("A") {
		t.Fatal("SPA code should be cleared by explicit clear")
	}

	// Deleting the profile removes its SPA secret.
	if err := service.SaveProfileWithCredentials(profile, "", "fc14116030915409", false); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteProfile("A"); err != nil {
		t.Fatal(err)
	}
	if _, err := secrets.Get("A.spa"); err == nil {
		t.Fatal("SPA secret should be deleted with the profile")
	}
}
