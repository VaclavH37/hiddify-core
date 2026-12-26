//go:build with_gvisor && linux

package hcore

import (
	"bytes"
	"net/netip"
	"os"
	"reflect"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/v2/raynurltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
	sbtun "github.com/sagernet/sing-box/protocol/tun"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/json/badoption"
)

// tunReaderStops reaches the reader through two unexported fields. If an engine
// bump renames one, it still builds and quietly stops doing anything. Then check
// whether sing-tun's LinkEndpointFilter.Attach passes nil through by itself,
// and if it does, delete tunreader_gvisor.go and this test.
func TestTunReaderIsReachable(t *testing.T) {
	stack, found := reflect.TypeFor[sbtun.Inbound]().FieldByName("tunStack")
	if !found || !reflect.TypeFor[*tun.GVisor]().AssignableTo(stack.Type) {
		t.Errorf("tun.Inbound.tunStack is gone or can't hold a *tun.GVisor: %v", stack.Type)
	}
	endpoint, found := reflect.TypeFor[tun.GVisor]().FieldByName("endpoint")
	if !found || !reflect.TypeFor[*tun.LinkEndpointFilter]().AssignableTo(endpoint.Type) {
		t.Errorf("tun.GVisor.endpoint is gone or can't hold a *tun.LinkEndpointFilter: %v", endpoint.Type)
	}
}

// tunReaders counts the goroutines blocked reading a tun device.
func tunReaders() int {
	var dump bytes.Buffer
	_ = pprof.Lookup("goroutine").WriteTo(&dump, 2)
	return strings.Count(dump.String(), "rawfile.BlockingPollUntilStopped(")
}

// Each stop used to leave its reader behind, and with it the closed device.
func TestStopEndsTheTunReader(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("opening a tun device needs root")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("no /dev/net/tun here")
	}
	const device = "rayntest0"
	options := option.Options{
		Log: &option.LogOptions{Disabled: true},
		Inbounds: []option.Inbound{{
			Type: C.TypeTun,
			Tag:  "tun-in",
			// No auto_route: the test must not touch this machine's routing.
			Options: &option.TunInboundOptions{
				InterfaceName: device,
				Stack:         "gvisor",
				Address:       badoption.Listable[netip.Prefix]{netip.MustParsePrefix("172.31.255.1/30")},
			},
		}},
		Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct"}},
	}
	before := tunReaders()
	for i := 0; i < 10; i++ {
		ss, err := NewService(raynurltest.Context(libbox.BaseContext(nil)), options)
		if err != nil {
			t.Fatal(err)
		}
		if got := tunReaders(); got != before+1 {
			t.Fatalf("start %d: %d readers, want %d; the count proves nothing", i, got, before+1)
		}
		began := time.Now()
		if err := CloseStartedService(ss); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(began); took > tunReaderStopTimeout {
			t.Errorf("stop %d took %v", i, took)
		}
		if got := tunReaders(); got != before {
			t.Fatalf("stop %d left %d reader(s) behind", i, got-before)
		}
		// The kernel removes a device shortly after its last user lets go. One
		// that a reader still holds never goes.
		gone := time.Now().Add(2 * time.Second)
		for {
			if _, err := os.Stat("/sys/class/net/" + device); err != nil {
				break
			}
			if time.Now().After(gone) {
				t.Fatalf("stop %d left the device behind", i)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}
