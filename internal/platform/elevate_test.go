package platform

import (
	"testing"
	"time"
)

func TestParseWaitPID(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		wantID int
		wantOK bool
	}{
		{name: "absent", args: []string{"--foo"}, wantID: 0, wantOK: false},
		{name: "separate flag", args: []string{"--wait-pid", "12345"}, wantID: 12345, wantOK: true},
		{name: "equals flag", args: []string{"--wait-pid=6789"}, wantID: 6789, wantOK: true},
		{name: "zero rejected", args: []string{"--wait-pid", "0"}, wantID: 0, wantOK: false},
		{name: "negative rejected", args: []string{"--wait-pid=-10"}, wantID: 0, wantOK: false},
		{name: "invalid rejected", args: []string{"--wait-pid", "abc"}, wantID: 0, wantOK: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotID, gotOK := ParseWaitPID(tc.args)
			if gotID != tc.wantID || gotOK != tc.wantOK {
				t.Fatalf("ParseWaitPID(%v) = (%d, %v), want (%d, %v)", tc.args, gotID, gotOK, tc.wantID, tc.wantOK)
			}
		})
	}
}

func TestWaitForParentExitNoopWithoutFlag(t *testing.T) {
	start := time.Now()
	WaitForParentExit(nil, time.Second)
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("WaitForParentExit blocked unexpectedly without flag")
	}
}
