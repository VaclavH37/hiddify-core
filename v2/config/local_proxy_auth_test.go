package config

import (
	"context"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// The app derives the same password from the same secret
// (test/hiddifycore/local_proxy_auth_test.dart pins this vector too). If the
// two ever disagree, every tunnel-only fetch the app makes is refused.
func TestLocalProxyPasswordVector(t *testing.T) {
	const want = "4fe0e9e5aa4bd820c647025407c9e346c0faabb53ec2e05d2e146caca1fd8655"
	if got := LocalProxyPassword("rayn-test-secret"); got != want {
		t.Fatalf("LocalProxyPassword(\"rayn-test-secret\") = %s, want %s", got, want)
	}
	if got := LocalProxyPassword(""); got != "" {
		t.Fatalf("no secret must mean no password, got %q", got)
	}
}

func mixedInbounds(t *testing.T, built *option.Options) []*option.HTTPMixedInboundOptions {
	t.Helper()
	var mixed []*option.HTTPMixedInboundOptions
	for _, inbound := range built.Inbounds {
		if inbound.Type == C.TypeMixed {
			mixed = append(mixed, inbound.Options.(*option.HTTPMixedInboundOptions))
		}
	}
	if len(mixed) == 0 {
		t.Fatal("the built config has no mixed inbound")
	}
	return mixed
}

// Every local listener asks for the password the start passes in, and only
// the mixed one: nothing else takes users.
func TestLocalMixedPortAsksForThePassword(t *testing.T) {
	const password = "derived-password"
	built := mustBuildShipped(t, WithLocalProxyPassword(t.Context(), password), nil)
	for _, mixed := range mixedInbounds(t, built) {
		if len(mixed.Users) != 1 || mixed.Users[0].Username != LocalProxyUser || mixed.Users[0].Password != password {
			t.Errorf("mixed inbound on %v:%d asks for %+v, want user %q with the derived password",
				mixed.Listen, mixed.ListenPort, mixed.Users, LocalProxyUser)
		}
	}
}

// No password in the context, no users: the side instances (RunInstance),
// whose own SOCKS client sends none, the golden configs, and a core set up
// without a secret.
func TestLocalMixedPortOpenWithoutAPassword(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"no password in the context": t.Context(),
		"an empty password":          WithLocalProxyPassword(t.Context(), ""),
	} {
		built := mustBuildShipped(t, ctx, nil)
		for _, mixed := range mixedInbounds(t, built) {
			if len(mixed.Users) != 0 {
				t.Errorf("%s: mixed inbound asks for %+v", name, mixed.Users)
			}
		}
	}
}

// A system proxy can't send a password, so the port it points at takes none.
// The app never sets one (it is locked to TUN); this keeps the option safe.
func TestSystemProxyPortTakesNoPassword(t *testing.T) {
	built := mustBuildShipped(t, WithLocalProxyPassword(t.Context(), "derived-password"), func(o *HiddifyOptions) {
		o.SetSystemProxy = true
	})
	for _, mixed := range mixedInbounds(t, built) {
		if len(mixed.Users) != 0 {
			t.Errorf("the system proxy port asks for %+v", mixed.Users)
		}
	}
}
