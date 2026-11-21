package hcore

// localProxySecret is the gRPC secret the local mixed port's password is
// derived from (config.LocalProxyPassword): the secret of the core the app
// talks to about the tunnel, which is the value the app derives it from too.
//
//   - Android and iOS: the background core's (mode 4), the one the VPN service
//     or packet tunnel is set up with. On Android the app's foreground core
//     shares this process, so the background entry wins whenever there is one,
//     even when it is empty: a service the system started before the app ever
//     ran has no secret, and the app then sends no password either.
//   - Desktop: the foreground core's (mode 1); there is no background core.
//
// An empty result means no password, which is how a core set up without a
// secret (the standalone CLI, mode 3) keeps working as before.
//
// The background secret is rotated on every connect, before the service is
// set up, and a stop closes that server, so the value read at start is the
// one the app holds; the same one every background RPC is checked against.
func localProxySecret() string {
	mu.Lock()
	defer mu.Unlock()
	for _, mode := range []SetupMode{SetupMode_GRPC_BACKGROUND_INSECURE, SetupMode_GRPC_BACKGROUND} {
		if secret, ok := grpcSecrets[mode]; ok {
			return secret
		}
	}
	return grpcSecrets[SetupMode_GRPC_NORMAL]
}
