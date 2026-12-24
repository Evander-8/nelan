package app_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"nelan/internal/app"
	"nelan/internal/store"
	"nelan/internal/vpn"
)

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
	case <-time.After(time.Second):
		t.Fatal("connector was not called")
	}
	if err := service.Disconnect("A", false); err != nil {
		t.Fatal(err)
	}

	// Editing the display name with an empty code keeps the saved security code.
	profile.Name = "Corp 2"
	if err := service.SaveProfileWithCredentials(profile, "", "", false); err != nil {
		t.Fatal(err)
	}
	if service.SavedSPA("A") != "j7vU-uv2V-GrJu" {
		t.Fatal("SPA code should be preserved when editing unrelated fields")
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
