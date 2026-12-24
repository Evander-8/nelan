package integration_test

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"nelan/internal/network/routing"
	"nelan/internal/vpn"
)

type memSecrets struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newMemSecrets() *memSecrets {
	return &memSecrets{data: make(map[string][]byte)}
}

func (m *memSecrets) Get(key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[key]
	if !ok {
		return nil, mygo.ErrSecretNotFound
	}
	return slices.Clone(v), nil
}

func (m *memSecrets) Set(key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = slices.Clone(value)
	return nil
}

func (m *memSecrets) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

type fakeProxySys struct {
	mu      sync.Mutex
	address string
}

func (f *fakeProxySys) Enable(_ context.Context, addr string) error {
	f.mu.Lock()
	f.address = addr
	f.mu.Unlock()
	return nil
}

func (f *fakeProxySys) Disable(_ context.Context) error {
	f.mu.Lock()
	f.address = ""
	f.mu.Unlock()
	return nil
}

type fakeTunDev struct {
	name string
}

func (f *fakeTunDev) InterfaceName() string { return f.name }
func (f *fakeTunDev) Close() error          { return nil }

type fakeSession struct {
	resources []routing.Resource
	dial      func(context.Context, string, string) (net.Conn, error)
}

func (f *fakeSession) Resources() []routing.Resource { return slices.Clone(f.resources) }
func (f *fakeSession) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if f.dial != nil {
		return f.dial(ctx, network, address)
	}
	return nil, errors.New("not implemented in test")
}
func (f *fakeSession) Close() error { return nil }

func switchChecked(tt *ui.Tester, name string) bool {
	info, ok := tt.AccessByRole(ui.RoleSwitch, name)
	return ok && info.Checked
}

func assertCleanUI(t *testing.T, tt *ui.Tester) {
	t.Helper()
	if got := tt.Untracked(); len(got) > 0 {
		t.Errorf("发现未跟踪的信号读取: %v", got)
	}
	if got := tt.StaticEffects(); len(got) > 0 {
		t.Errorf("发现无依赖的 effect: %v", got)
	}
	if got := tt.OwnedWrites(); len(got) > 0 {
		t.Errorf("发现越界信号写入: %v", got)
	}
}

func waitUntil(t *testing.T, tt *ui.Tester, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待超时（%s），当前文本：%v", desc, tt.Texts())
		}
		tt.Advance(20 * time.Millisecond)
		time.Sleep(5 * time.Millisecond)
	}
}

func makeCaptchaPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.RGBA{R: 230, G: 236, B: 245, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func testPasswordGateway(context.Context, string) (vpn.GatewayAuth, error) {
	return vpn.GatewayAuth{Options: []vpn.AuthOption{
		{AuthType: "auth/psw", AuthName: "密码登录", LoginDomain: "local", Supported: true},
	}}, nil
}
