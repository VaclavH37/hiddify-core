package config

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"

	"github.com/sagernet/sing/common/auth"
)

// The local mixed port (MixedPort, 127.0.0.1:12334) is open while the core
// runs, and loopback is shared by every app on the device, so without a
// password any of them could route its traffic through the tunnel. The app
// needs the port for its own tunnel-only fetches (rule-set and app updates,
// the middleware probes), so it can't simply be closed in VPN mode as
// upstream does.
//
// The password is derived from the gRPC secret the app already shares with
// the core that runs the tunnel, so nothing new is stored or sent: the core
// derives it at start (hcore.localProxySecret), and the app derives the same
// value from the same secret (lib/hiddifycore/core_interface/local_proxy_auth.dart).
// Both halves pin the same test vector.

// LocalProxyUser is the user name the local mixed port asks for.
const LocalProxyUser = "rayn"

// localProxyLabel separates this use of the gRPC secret from its others.
const localProxyLabel = "rayn-local-proxy"

// LocalProxyPassword is the local mixed port's password for a gRPC secret:
// HMAC-SHA256 keyed with the secret over localProxyLabel, as lower-case hex.
// No secret, no password.
func LocalProxyPassword(secret string) string {
	if secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(localProxyLabel))
	return hex.EncodeToString(mac.Sum(nil))
}

type localProxyPasswordKey struct{}

// WithLocalProxyPassword makes the config built under ctx ask for password on
// the local mixed port. It travels in the context rather than in
// HiddifyOptions, so it is never persisted, logged with the options, or
// carried into the side instances, which build without it.
func WithLocalProxyPassword(ctx context.Context, password string) context.Context {
	return context.WithValue(ctx, localProxyPasswordKey{}, password)
}

// localProxyUsers are the users the local mixed port asks for: none without a
// password, and none when it is the system proxy, which can't send one.
func localProxyUsers(ctx context.Context, hopt *HiddifyOptions) []auth.User {
	password, _ := ctx.Value(localProxyPasswordKey{}).(string)
	if password == "" || hopt.SetSystemProxy {
		return nil
	}
	return []auth.User{{Username: LocalProxyUser, Password: password}}
}
