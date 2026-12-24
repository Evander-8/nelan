//go:build e2e

package testutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func SavePNGIfConfigured(t *testing.T, name string, data []byte) {
	t.Helper()
	dir := strings.TrimSpace(os.Getenv("NELAN_SCREENSHOT_DIR"))
	if dir == "" {
		return
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join("..", "..", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("创建截图目录失败：%v", err)
	}
	outPath := filepath.Join(dir, name)
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		t.Fatalf("写入截图 %s 失败：%v", outPath, err)
	}
	t.Logf("saved screenshot: %s (%d bytes)", outPath, len(data))
}
