package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func taggedOutbounds(tags ...string) *option.Options {
	list := make([]option.Outbound, 0, len(tags))
	for _, tag := range tags {
		list = append(list, option.Outbound{Type: "direct", Tag: tag, Options: &option.DirectOutboundOptions{}})
	}
	return &option.Options{Outbounds: list}
}

// groupsOf builds a shipped config from [in] and returns the selector's and the
// url-test group's members.
func groupsOf(t *testing.T, in *option.Options) (selector *option.SelectorOutboundOptions, fastest *option.URLTestOutboundOptions) {
	t.Helper()
	opts := DefaultHiddifyOptions()
	shipped(opts)
	built, err := BuildConfig(t.Context(), opts, &ReadOptions{Options: in})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	for _, o := range built.Outbounds {
		switch o.Tag {
		case OutboundSelectTag:
			selector, _ = o.Options.(*option.SelectorOutboundOptions)
		case OutboundURLTestTag:
			fastest, _ = o.Options.(*option.URLTestOutboundOptions)
		}
	}
	if selector == nil {
		t.Fatalf("no %q selector in the built config", OutboundSelectTag)
	}
	return selector, fastest
}

// "Fastest server" never chooses a direct node, but the user still can.
//
// A direct node (`EXIT-[SPECIAL] …`) has its own server and egresses there,
// without going through the tier's hub. As a url-test member it took over
// whenever the hub died: Fastest moved users onto it with no failover and
// nothing reported to the middleware, and the group's tolerance kept them there
// after the hub came back.
//
// DESIGN-INVARIANTS.md#fastest-skips-direct-node
func TestFastestSkipsTheDirectNode(t *testing.T) {
	la, tokyo, special := "EXIT-Los Angeles, US🇺🇸", "EXIT-Tokyo, JP🇯🇵", "EXIT-[SPECIAL] Tokyo, JP🇯🇵"

	selector, fastest := groupsOf(t, taggedOutbounds(la, tokyo, special))
	if fastest == nil {
		t.Fatalf("no %q group in the built config", OutboundURLTestTag)
	}
	if want := []string{la, tokyo}; !slices.Equal(fastest.Outbounds, want) {
		t.Errorf("Fastest members = %v, want %v (no direct node)", fastest.Outbounds, want)
	}
	if want := []string{OutboundURLTestTag, la, tokyo, special}; !slices.Equal(selector.Outbounds, want) {
		t.Errorf("selector members = %v, want %v (the direct node stays selectable)", selector.Outbounds, want)
	}
	if selector.Default != OutboundURLTestTag {
		t.Errorf("selector default = %q, want %q", selector.Default, OutboundURLTestTag)
	}
}

// With only direct nodes there is nothing else to choose, and an empty url-test
// group would fail to start, so Fastest keeps them.
func TestFastestKeepsDirectNodesWhenThereIsNothingElse(t *testing.T) {
	a, b := "EXIT-[SPECIAL] Tokyo, JP🇯🇵", "EXIT-[SPECIAL] Seoul, KR🇰🇷"
	_, fastest := groupsOf(t, taggedOutbounds(a, b))
	if fastest == nil {
		t.Fatalf("no %q group in the built config", OutboundURLTestTag)
	}
	if want := []string{a, b}; !slices.Equal(fastest.Outbounds, want) {
		t.Errorf("Fastest members = %v, want %v", fastest.Outbounds, want)
	}
}

func TestIsDirectNodeTag(t *testing.T) {
	for tag, want := range map[string]bool{
		"EXIT-[SPECIAL] Tokyo, JP🇯🇵": true,
		"EXIT-[SPECIAL]":             true,
		"EXIT-Tokyo, JP🇯🇵":           false,
		"[SPECIAL] Tokyo":            false,
		"EXIT-[special] Tokyo":       false,
		"exit-[SPECIAL] Tokyo":       false,
		"":                           false,
	} {
		if got := isDirectNodeTag(tag); got != want {
			t.Errorf("isDirectNodeTag(%q) = %v, want %v", tag, got, want)
		}
	}
}

// The app classifies direct nodes with the same literal: its failover checks
// leave them out. If the two sides disagreed, the core would keep a node out
// of Fastest that the app still counted as hub evidence, or the reverse.
//
// Skipped where the app is not checked out next to the core (the core's own CI).
//
// DESIGN-INVARIANTS.md#fastest-skips-direct-node
func TestDirectNodePrefixMatchesTheApp(t *testing.T) {
	path := filepath.Join("..", "..", "..", "lib", "features", "profile", "model", "direct_node.dart")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("app source not available (%v)", err)
	}
	want := "const directNodeTagPrefix = '" + DirectNodeTagPrefix + "';"
	if !strings.Contains(string(src), want) {
		t.Errorf("%s does not declare %s", path, want)
	}
}
