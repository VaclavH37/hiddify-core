package config

import (
	"context"
	_ "unsafe" // for go:linkname

	"github.com/sagernet/sing-box/hiddify/ipinfo"
	N "github.com/sagernet/sing/common/network"
)

// sing-box 1.14's outbound monitoring asks a third-party service for the public
// IP and location of every outbound it tests: ipinfo.GetIpInfo, once per
// outbound per core start, working through up to twelve services on failure and
// three of them over plain HTTP. Nobody chose this; it arrived with the engine
// bump, and it is exactly the kind of ambient outbound call this product does
// not make. Through the direct outbounds it hands a third party the user's real
// IP address; through the exits, the addresses of our nodes.
//
// It cannot be switched off: option.MonitoringOptions has no flag for it, and
// editing hiddify-sing-box would mean maintaining a third fork. So the lists it
// walks are replaced here, from outside, with one entry that answers without
// touching the network.
//
// Refusing to resolve the hostnames, as a DNS reject rule did until 1.6.4, does
// not work and never did. A direct outbound resolves through
// route.default_domain_resolver, and a lookup that names its transport skips the
// DNS rules (Router.Lookup). A VLESS exit sends the hostname to the hub
// unresolved, so the client's DNS is never asked. Hub logs from October show the
// lookups passing straight through.
//
// A variable linkname binds by symbol name and is not checked: if a sing-box bump
// renames these lists, this still builds and silently writes to variables nothing
// reads. TestIPLookupsNeverDial is what catches that.
//
//go:linkname ipinfoProviders github.com/sagernet/sing-box/hiddify/ipinfo.providers
var ipinfoProviders []ipinfo.Provider

//go:linkname ipinfoFallbackProviders github.com/sagernet/sing-box/hiddify/ipinfo.fallbackProviders
var ipinfoFallbackProviders []ipinfo.Provider

// noIPLookupDelay is what the monitor compares with the delay it measured, and
// keeps whichever is lower. This can never be the lower one, so the latency a
// location shows is always the real URL test. It is the core's "no answer" value.
const noIPLookupDelay uint16 = 65535

// noIPLookup is the one entry left in those lists.
//
// It succeeds, with nothing filled in, rather than failing. The monitor only asks
// again for an outbound with no IP info on record, so a failure would repeat at
// every test, each with a WARN in the log; an empty answer settles it for the
// session. Nothing depends on the content: exits take their flag from the tag the
// middleware writes, and the probe's country was only ever a fallback for a tag
// without one.
type noIPLookup struct{}

func (noIPLookup) GetIPInfo(context.Context, N.Dialer) (*ipinfo.IpInfo, uint16, error) {
	return &ipinfo.IpInfo{}, noIPLookupDelay, nil
}

func (noIPLookup) GetName() string { return "" }

// Importing ipinfo guarantees its own initialisation, which fills these lists,
// has already run. Non-empty because GetIpInfo indexes them with rand.Intn(len),
// which panics on zero.
func init() {
	ipinfoProviders = []ipinfo.Provider{noIPLookup{}}
	ipinfoFallbackProviders = []ipinfo.Provider{noIPLookup{}}
}
