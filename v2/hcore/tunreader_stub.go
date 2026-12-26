//go:build !with_gvisor

package hcore

import "github.com/sagernet/sing-box/daemon"

// No gVisor stack, no reader to end; see tunreader_gvisor.go.
func tunReaderStops(*daemon.StartedService) []func() { return nil }
