package app_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"nelan/internal/app"
)

func TestLogStoreRingBufferFormatClearAndRedact(t *testing.T) {
	logs := app.NewLogStore(3)
	for i := 1; i <= 5; i++ {
		logs.Addf(app.LogInfo, "entry-%d", i)
	}
	entries := logs.Entries()
	if len(entries) != 3 {
		t.Fatalf("len(entries) = %d, want 3", len(entries))
	}
	for i, want := range []string{"entry-3", "entry-4", "entry-5"} {
		if entries[i].Message != want {
			t.Fatalf("entries[%d].Message = %q, want %q", i, entries[i].Message, want)
		}
	}
	formatted := logs.FormatAll()
	if !strings.Contains(formatted, "[INFO] entry-3") || !strings.Contains(formatted, "[INFO] entry-5") {
		t.Fatalf("unexpected FormatAll: %q", formatted)
	}
	select {
	case <-logs.Changes():
	default:
		t.Fatal("expected change signal")
	}

	logs.Clear()
	if len(logs.Entries()) != 0 || logs.FormatAll() != "" {
		t.Fatal("expected empty logs after Clear")
	}

	if got := app.RedactURL("https://user:secret@vpn.example.org/passport/v1/auth/cas?ticket=ST-12345#frag"); got != "https://vpn.example.org/passport/v1/auth/cas" {
		t.Fatalf("RedactURL = %q", got)
	}
}

func TestLogStoreConcurrentAccess(t *testing.T) {
	logs := app.NewLogStore(50)
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 30 {
				logs.Add(app.LogWarn, fmt.Sprintf("g%d-%d", id, i))
				_ = logs.Entries()
			}
		}(g)
	}
	wg.Wait()
	if len(logs.Entries()) != 50 {
		t.Fatalf("len(entries) = %d, want 50", len(logs.Entries()))
	}
}

func TestLogStoreSubscribeFanOutAndUnsubscribe(t *testing.T) {
	var nilLogs *app.LogStore
	nilCh, nilUnsub := nilLogs.Subscribe()
	if nilCh != nil {
		t.Fatal("expected nil channel from nil LogStore.Subscribe()")
	}
	nilUnsub()

	logs := app.NewLogStore(50)
	ch1, unsub1 := logs.Subscribe()
	ch2, unsub2 := logs.Subscribe()
	ch3, unsub3 := logs.Subscribe()
	defer unsub2()
	defer unsub3()

	logs.Add(app.LogInfo, "hello")

	for i, ch := range []<-chan struct{}{ch1, ch2, ch3, logs.Changes()} {
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatalf("subscriber %d did not receive log notification", i)
		}
	}

	// Idempotent unsubscribe.
	unsub1()
	unsub1()

	logs.Add(app.LogWarn, "world")
	select {
	case <-ch1:
		t.Fatal("unsubscribed log subscriber should not receive notifications")
	case <-time.After(50 * time.Millisecond):
	}
	for i, ch := range []<-chan struct{}{ch2, ch3} {
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatalf("active subscriber %d did not receive second log notification", i+2)
		}
	}
}

func TestLogStoreRedactsSensitiveTokens(t *testing.T) {
	logs := app.NewLogStore(10)
	logs.Add(app.LogWarn, "login failed: password=sample-pass&token=sample-tok&sid=sample-sid")
	logs.Add(app.LogWarn, "Authorization: Bearer sample-bearer")
	logs.Add(app.LogWarn, "Cookie: sid=sample-cookie")
	logs.Add(app.LogWarn, "X-Response-Sig: deadbeef0123")

	all := logs.FormatAll()
	for _, secret := range []string{"sample-pass", "sample-tok", "sample-sid", "sample-bearer", "sample-cookie", "deadbeef0123"} {
		if strings.Contains(all, secret) {
			t.Fatalf("log leaked sensitive value %q in %q", secret, all)
		}
	}
	if !strings.Contains(all, "password=<redacted>") ||
		!strings.Contains(all, "token=<redacted>") ||
		!strings.Contains(all, "sid=<redacted>") ||
		!strings.Contains(all, "Authorization: <redacted>") ||
		!strings.Contains(all, "Cookie: <redacted>") ||
		!strings.Contains(all, "X-Response-Sig: <redacted>") {
		t.Fatalf("expected redacted markers in %q", all)
	}
}
