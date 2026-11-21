package hcore

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/hiddify/hiddify-core/v2/config"
	"github.com/hiddify/hiddify-core/v2/raynurltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/json/badoption"
)

// withSecrets runs body with grpcSecrets replaced by secrets, and restores it.
func withSecrets(t *testing.T, secrets map[SetupMode]string, body func()) {
	t.Helper()
	mu.Lock()
	saved := grpcSecrets
	grpcSecrets = secrets
	mu.Unlock()
	defer func() {
		mu.Lock()
		grpcSecrets = saved
		mu.Unlock()
	}()
	body()
}

// The password follows the secret of the core the app talks to about the
// tunnel: the background core's on mobile, the foreground core's on desktop.
func TestLocalProxySecretFollowsTheTunnelCore(t *testing.T) {
	cases := []struct {
		name    string
		secrets map[SetupMode]string
		want    string
	}{
		{"desktop: foreground core only", map[SetupMode]string{SetupMode_GRPC_NORMAL: "fg"}, "fg"},
		{"iOS packet tunnel: background core only", map[SetupMode]string{SetupMode_GRPC_BACKGROUND_INSECURE: "bg"}, "bg"},
		{"Android: both cores in one process", map[SetupMode]string{SetupMode_GRPC_NORMAL: "fg", SetupMode_GRPC_BACKGROUND_INSECURE: "bg"}, "bg"},
		// A VPN service the system started before the app ever ran: the app has
		// no background secret either, so it sends no password. Falling back to
		// the foreground secret here would lock the app out of the port.
		{"Android: background core set up without a secret", map[SetupMode]string{SetupMode_GRPC_NORMAL: "fg", SetupMode_GRPC_BACKGROUND_INSECURE: ""}, ""},
		{"standalone CLI: insecure mode, no secret", map[SetupMode]string{SetupMode_GRPC_NORMAL_INSECURE: ""}, ""},
		{"nothing set up", map[SetupMode]string{}, ""},
	}
	for _, c := range cases {
		withSecrets(t, c.secrets, func() {
			if got := localProxySecret(); got != c.want {
				t.Errorf("%s: localProxySecret() = %q, want %q", c.name, got, c.want)
			}
		})
	}
}

// End to end through sing-box: a mixed inbound built with the derived password
// refuses a request without it (407) and with a wrong one, and serves one with
// it. This is what the app's HttpClient sends, as Proxy-Authorization: Basic.
func TestLocalProxyRefusesRequestsWithoutThePassword(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "through")
	}))
	defer target.Close()

	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()

	password := config.LocalProxyPassword("rayn-test-secret")
	addr := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
	ss, err := NewService(raynurltest.Context(libbox.BaseContext(nil)), option.Options{
		Log: &option.LogOptions{Disabled: true},
		Inbounds: []option.Inbound{{
			Type: C.TypeMixed,
			Tag:  "mixed-in",
			Options: &option.HTTPMixedInboundOptions{
				ListenOptions: option.ListenOptions{Listen: &addr, ListenPort: uint16(port)},
				Users:         []auth.User{{Username: config.LocalProxyUser, Password: password}},
			},
		}},
		Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer CloseStartedService(ss)

	get := func(user *url.Userinfo) (int, string) {
		t.Helper()
		proxy := &url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(port), User: user}
		client := &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(proxy)},
			Timeout:   5 * time.Second,
		}
		resp, err := client.Get(target.URL)
		if err != nil {
			t.Fatalf("GET through the proxy: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	if status, _ := get(nil); status != http.StatusProxyAuthRequired {
		t.Errorf("no password: status %d, want 407", status)
	}
	if status, _ := get(url.UserPassword(config.LocalProxyUser, "wrong")); status != http.StatusProxyAuthRequired {
		t.Errorf("wrong password: status %d, want 407", status)
	}
	if status, body := get(url.UserPassword(config.LocalProxyUser, password)); status != http.StatusOK || body != "through" {
		t.Errorf("derived password: status %d body %q, want 200 \"through\"", status, body)
	}
}
