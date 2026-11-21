package hcore

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/v2/raynurltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// Every start built a daemon.StartedService whose five observer goroutines
// only Close ends, and the core called CloseService alone. A start that fails
// is the case nobody else can clean up: NewService never hands the service
// out. Twenty of them used to leave a hundred goroutines behind.
func TestFailedStartsLeaveNoGoroutines(t *testing.T) {
	// The port is taken, so every start fails when the inbound listens.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	addr := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
	options := option.Options{
		Log: &option.LogOptions{Disabled: true},
		Inbounds: []option.Inbound{{
			Type: C.TypeMixed,
			Tag:  "mixed-in",
			Options: &option.HTTPMixedInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     &addr,
					ListenPort: uint16(busy.Addr().(*net.TCPAddr).Port),
				},
			},
		}},
		Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct"}},
	}
	ctx := raynurltest.Context(libbox.BaseContext(nil))
	failedStart := func() {
		t.Helper()
		if ss, err := NewService(ctx, options); err == nil {
			CloseStartedService(ss)
			t.Fatal("the start succeeded on a port that is taken")
		}
	}

	// Package-level goroutines started by the first box are not a leak.
	failedStart()
	failedStart()
	before := steadyGoroutines()

	const starts = 20
	for i := 0; i < starts; i++ {
		failedStart()
	}
	// Well under one goroutine per start; the leak was five per start.
	if after := settledGoroutines(before + starts/2); after > before+starts/2 {
		t.Fatalf("%d failed starts left %d goroutines behind (%d before, %d after)", starts, after-before, before, after)
	}
}

// steadyGoroutines returns the goroutine count once it has held for 200 ms, or
// after two seconds.
func steadyGoroutines() int {
	deadline := time.Now().Add(2 * time.Second)
	last, held := -1, 0
	for {
		runtime.GC()
		n := runtime.NumGoroutine()
		if n == last {
			held++
		} else {
			last, held = n, 0
		}
		if held >= 4 || time.Now().After(deadline) {
			return n
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// settledGoroutines waits up to five seconds for the goroutine count to drop
// to at most target, and returns the count it ends at.
func settledGoroutines(target int) int {
	deadline := time.Now().Add(5 * time.Second)
	for {
		runtime.GC()
		n := runtime.NumGoroutine()
		if n <= target || time.Now().After(deadline) {
			return n
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Every place that drops a service goes through CloseStartedService; a bare
// ss.CloseService() leaves the observer goroutines running.
func TestNoBareCloseServiceCalls(t *testing.T) {
	var found []string
	err := filepath.WalkDir("..", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(content), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if strings.Contains(line, ".CloseService()") {
				found = append(found, filepath.ToSlash(path)+":"+strconv.Itoa(i+1))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The one inside CloseStartedService itself.
	if len(found) != 1 || !strings.HasPrefix(found[0], "../hcore/service.go:") {
		t.Fatalf("CloseService() called outside CloseStartedService: %v", found)
	}
}
