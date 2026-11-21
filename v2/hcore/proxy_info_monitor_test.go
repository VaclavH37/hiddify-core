package hcore

import (
	"os"
	"strings"
	"testing"
)

// The proxies stream wakes the outbound monitoring when it opens, so a list
// the app is showing gets pings even after the core has been idle; and it
// returns an error rather than panicking, taking the core with it, when there
// is no monitoring.
//
// It touches once per stream and keeps no timer. The streams behind the active
// proxy and the location list are keep-alive providers, open whenever the VPN
// runs, and on Android the Dart side lives on behind the VPN service: a
// periodic touch (upstream's choice) would keep every location probed for the
// whole session, screen off included.
//
// A source scan, because the monitoring's activity state is private to
// sing-box and a stream needs a running box.
func TestProxiesStreamTouchesMonitoringOnce(t *testing.T) {
	src, err := os.ReadFile("proxy_info.go")
	if err != nil {
		t.Fatal(err)
	}
	const header = "func (h *HiddifyInstance) AllProxiesInfoStream("
	start := strings.Index(string(src), header)
	if start < 0 {
		t.Fatalf("%s not found", header)
	}
	body := string(src[start:])
	if end := strings.Index(body, "\n}\n"); end >= 0 {
		body = body[:end]
	}
	var code strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "//") {
			code.WriteString(line)
			code.WriteString("\n")
		}
	}
	stream := code.String()

	guard := strings.Index(stream, "if monitor == nil {")
	touch := strings.Index(stream, "monitor.Touch()")
	firstUse := strings.Index(stream, "monitor.OutboundsHistory(")
	switch {
	case guard < 0:
		t.Error("no nil check on the monitoring: a stream opened before it is ready panics the core")
	case touch < 0:
		t.Error("the stream no longer touches the monitoring when it opens")
	case firstUse < 0:
		t.Error("the stream no longer reads the monitoring; update this test")
	case !(guard < touch && touch < firstUse):
		t.Error("the nil check, the touch and the first read are out of order")
	}
	if strings.Count(stream, "monitor.Touch()") > 1 {
		t.Error("the stream touches the monitoring more than once; a periodic touch keeps it awake for the whole session on Android")
	}
	if strings.Contains(stream, "time.NewTicker(") {
		t.Error("a ticker in the stream; a periodic touch keeps the monitoring awake for the whole session on Android")
	}
}
