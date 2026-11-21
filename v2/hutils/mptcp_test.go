package hutils

import (
	"net"
	"testing"
)

// go.mod carries `godebug multipathtcp=0`, so no listener or dialer built in
// this module uses Multipath TCP unless it asks. Without the line, Go 1.24+
// listens on MPTCP by default on Linux. These report the default the build
// picked up, whatever the OS supports, so the check runs on every platform.
//
// The setting reaches the desktop DLL, the CLI and `go test`, but not the
// gomobile builds (Android, iOS), which write their own main module.
func TestMultipathTCPIsOffByDefault(t *testing.T) {
	if (&net.ListenConfig{}).MultipathTCP() {
		t.Error("listeners use Multipath TCP by default; is `godebug multipathtcp=0` still in go.mod?")
	}
	if (&net.Dialer{}).MultipathTCP() {
		t.Error("dialers use Multipath TCP by default; is `godebug multipathtcp=0` still in go.mod?")
	}
}
