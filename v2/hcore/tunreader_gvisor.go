//go:build with_gvisor

package hcore

import (
	"fmt"
	"os"
	"reflect"
	"time"

	"github.com/sagernet/sing-box/daemon"
	sbtun "github.com/sagernet/sing-box/protocol/tun"
	tun "github.com/sagernet/sing-tun"
)

// tunReaderStopTimeout bounds the wait for a reader to end; it takes well under
// a millisecond. A stop must not hang on it.
const tunReaderStopTimeout = time.Second

// tunReaderStops returns what ends the reader of each tun ss has open. Collect
// them before the service closes, which forgets its instance, and call them
// after.
//
// Closing a gVisor tun is meant to end the goroutine that reads the device, and
// in the sing-tun this engine pins it does not. GVisor.Close asks for it with
// Attach(nil); LinkEndpointFilter wraps that nil in a dispatcher that is not
// nil, so the endpoint below never sees a request to stop. The reader stays
// blocked in poll(2), and that alone keeps the closed device alive. After a
// plain disconnect Android removes the device itself some seconds later. When a
// new tunnel comes first (off and on again within about a second, a restart
// after a failover), nothing ever does, and each time left a thread, a dead tun
// and the old network stack behind until the app was closed.
//
// Upstream added the missing nil check to sing-tun after 0.9.0, which the
// pinned engine cannot use. With it, the extra Attach(nil) here does nothing:
// delete this file when the engine moves.
//
// The two fields read here are not exported, so the compiler does not check
// their names. TestTunReaderIsReachable does.
func tunReaderStops(ss *daemon.StartedService) []func() {
	instance := ss.Instance()
	if instance == nil || instance.Box() == nil {
		return nil
	}
	var stops []func()
	for _, inbound := range instance.Box().Inbound().Inbounds() {
		tunInbound, isTun := inbound.(*sbtun.Inbound)
		if !isTun {
			continue
		}
		gvisor, isGVisor := unexported(tunInbound, "tunStack").(*tun.GVisor)
		if !isGVisor || gvisor == nil {
			continue
		}
		filter, isFilter := unexported(gvisor, "endpoint").(*tun.LinkEndpointFilter)
		if !isFilter || filter == nil {
			continue
		}
		stops = append(stops, func() {
			done := make(chan struct{})
			go func() {
				defer close(done)
				filter.LinkEndpoint.Attach(nil)
			}()
			select {
			case <-done:
			case <-time.After(tunReaderStopTimeout):
				fmt.Fprintf(os.Stderr, "rayn: the tun reader did not end within %v\n", tunReaderStopTimeout)
			}
		})
	}
	return stops
}

// unexported returns the value of the field name in the struct ptr points to,
// or nil when there is no such field.
func unexported(ptr any, name string) any {
	field := reflect.ValueOf(ptr).Elem().FieldByName(name)
	if !field.IsValid() {
		return nil
	}
	return reflect.NewAt(field.Type(), field.Addr().UnsafePointer()).Elem().Interface()
}
