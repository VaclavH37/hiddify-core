//go:build linux && !android

package hutils

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TunAllowed answers from capget, which with LINUX_CAPABILITY_VERSION_3 writes
// two CapUserData. It used to pass one, so the kernel wrote past the buffer.
// The overrun itself can't be observed from here, so this pins the answer
// against the kernel's own report of the effective set in /proc/self/status,
// which doesn't go through capget at all.
func TestTunAllowedMatchesEffectiveCapabilities(t *testing.T) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		t.Skipf("no /proc/self/status: %v", err)
	}
	defer f.Close()

	var capEff uint64
	found := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if value, ok := strings.CutPrefix(scanner.Text(), "CapEff:"); ok {
			capEff, err = strconv.ParseUint(strings.TrimSpace(value), 16, 64)
			if err != nil {
				t.Fatalf("CapEff %q: %v", value, err)
			}
			found = true
			break
		}
	}
	if !found {
		t.Skip("no CapEff line in /proc/self/status")
	}

	want := capEff&(1<<unix.CAP_NET_ADMIN) != 0
	for i := 0; i < 100; i++ {
		if got := TunAllowed(); got != want {
			t.Fatalf("TunAllowed() = %v, but CapEff 0x%x says CAP_NET_ADMIN is %v", got, capEff, want)
		}
	}
}
