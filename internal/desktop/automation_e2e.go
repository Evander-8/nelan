//go:build e2e

package desktop

import (
	"os"
	"time"

	"github.com/egoist/mygo"
	_ "github.com/egoist/mygo/plugins/automation"
)

func init() {
	if os.Getenv("NELAN_E2E_REQUEST_QUIT") == "1" {
		mygo.App.WhenReady(func() {
			time.AfterFunc(800*time.Millisecond, func() { mygo.App.Quit() })
		})
	}
}
