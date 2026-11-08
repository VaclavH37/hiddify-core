package config

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
)

// recordingDialer stands in for an outbound and records every destination the
// IP lookup tries to reach through it.
type recordingDialer struct{ dialed *[]string }

func (d recordingDialer) DialContext(_ context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
	*d.dialed = append(*d.dialed, destination.String())
	return nil, errors.New("recordingDialer does not connect")
}

func (d recordingDialer) ListenPacket(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	*d.dialed = append(*d.dialed, destination.String())
	return nil, errors.New("recordingDialer does not connect")
}

// No IP-geolocation lookup may reach the network.
//
// sing-box 1.14's outbound monitoring calls ipinfo.GetIpInfo through every
// outbound it tests. Through a direct outbound that shows a third party the
// user's real IP address, and through an exit, the address of one of our nodes.
// ipinfo_off.go replaces the provider lists it walks.
//
// This is the test that replacement depends on, at the only function monitoring
// calls. A variable linkname binds by symbol name and nothing checks it, so if a
// sing-box bump renames those lists the code still builds, writes to variables
// nothing reads, and the lookups silently resume. The mitigation before this one,
// a DNS reject rule, stayed green here for months while the lookups went straight
// past it, because the test only checked that the rule was present. So this one
// measures what actually happens: whether anything is dialed.
func TestIPLookupsNeverDial(t *testing.T) {
	var dialed []string

	info, delay, err := ipinfo.GetIpInfo(log.StdLogger(), t.Context(), recordingDialer{dialed: &dialed})

	if len(dialed) != 0 {
		t.Fatalf("the IP lookup dialed %v; every one of those is a third party learning this "+
			"outbound's address. Have the ipinfo provider lists been renamed? See ipinfo_off.go.", dialed)
	}
	if err != nil {
		t.Errorf("GetIpInfo: %v; a failure makes the monitor ask again at every test", err)
	}
	if info == nil || *info != (ipinfo.IpInfo{}) {
		t.Errorf("GetIpInfo = %+v, want an empty answer", info)
	}
	// The monitor keeps the lower of this and the delay it measured.
	if delay != 65535 {
		t.Errorf("delay = %d, want 65535 so it can never replace a measured latency", delay)
	}
}

// The DNS reject rule this replaced refused users' own lookups of these sites
// through the tunnel, and that was all it ever did. It must not come back.
func TestIPCheckSitesStayResolvable(t *testing.T) {
	opts := DefaultHiddifyOptions()
	shipped(opts)

	built, err := BuildConfig(t.Context(), opts, &ReadOptions{Options: outbounds(2)})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}

	for _, rule := range built.DNS.Rules {
		if rule.DefaultOptions.Action != C.RuleActionTypeReject {
			continue
		}
		for _, site := range []string{"ip-api.com", "ipinfo.io", "ipwho.is", "api.country.is", "api.ip.sb"} {
			if slices.Contains(rule.DefaultOptions.Domain, site) {
				t.Errorf("a DNS rule rejects %s: it stops the user reaching the site, and does not "+
					"stop the monitor's lookups, which never consult these rules", site)
			}
		}
	}
}
