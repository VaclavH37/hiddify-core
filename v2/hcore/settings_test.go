package hcore

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hiddify/hiddify-core/v2/config"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
)

// These hold one rule: a connection without a tunnel is never reported as
// connected. In 1.6.7 a settings database the core could not open was enough.
// The core fell back to its defaults, over the settings the app had applied a
// moment before; the defaults have no tun; and it started, reported success, and
// Android showed "Connected" while all traffic went out directly.

// keepStatic restores the process-wide state these tests change.
func keepStatic(t *testing.T) {
	t.Helper()
	options, unsaved, platform := static.HiddifyOptions, static.settingsUnsaved, static.globalPlatformInterface
	t.Cleanup(func() {
		static.HiddifyOptions, static.settingsUnsaved, static.globalPlatformInterface = options, unsaved, platform
	})
}

const tunSettings = `{"enable-tun":true}`

func applied(t *testing.T) {
	t.Helper()
	if _, err := ChangeHiddifySettings(&ChangeHiddifySettingsRequest{HiddifySettingsJson: tunSettings}, false); err != nil {
		t.Fatal(err)
	}
	if !static.HiddifyOptions.EnableTun {
		t.Fatal("the settings were not applied")
	}
}

func TestSettingsThatCannotBeReadDoNotReplaceTheAppsOwn(t *testing.T) {
	keepStatic(t)
	for name, load := range map[string]func() (string, error){
		"the database can't be opened": func() (string, error) { return "", errors.New("manifest corrupted") },
		"nothing is saved":             func() (string, error) { return "", nil },
		"what is saved is not JSON":    func() (string, error) { return `{"enable-tun":`, nil },
	} {
		applied(t)
		restoreSettings(load)
		if !static.HiddifyOptions.EnableTun {
			t.Errorf("%s: the app's settings were replaced by the defaults", name)
		}
	}
}

func TestSavedSettingsAreRestored(t *testing.T) {
	keepStatic(t)
	saved := func() (string, error) { return tunSettings, nil }

	static.HiddifyOptions = nil
	restoreSettings(saved)
	if static.HiddifyOptions == nil || !static.HiddifyOptions.EnableTun {
		t.Error("a fresh process did not pick up the saved settings")
	}

	// Newer than the file, because saving them failed.
	applied(t)
	static.settingsUnsaved = true
	restoreSettings(func() (string, error) { return `{"enable-tun":false}`, nil })
	if !static.HiddifyOptions.EnableTun {
		t.Error("older saved settings replaced the ones that could not be saved")
	}

	static.HiddifyOptions, static.settingsUnsaved = nil, false
	restoreSettings(func() (string, error) { return "", errors.New("first run") })
	if static.HiddifyOptions == nil {
		t.Error("a first run was left without any options")
	}
}

type fakePlatform struct{ libbox.PlatformInterface }

func TestAPhoneNeverStartsWithoutATunnel(t *testing.T) {
	keepStatic(t)
	withTun := &option.Options{Inbounds: []option.Inbound{{Type: C.TypeMixed}, {Type: C.TypeTun}}}
	withoutTun := &option.Options{Inbounds: []option.Inbound{{Type: C.TypeMixed}}}

	static.globalPlatformInterface = nil
	if err := requireTun(withoutTun); err != nil {
		t.Errorf("a desktop or CLI start without a tun is allowed: %v", err)
	}
	static.globalPlatformInterface = fakePlatform{}
	if err := requireTun(withTun); err != nil {
		t.Errorf("refused a start with a tun: %v", err)
	}
	if err := requireTun(withoutTun); err == nil {
		t.Error("allowed a start without a tun")
	}

	// And through the front door, with the options the failure left behind.
	static.HiddifyOptions = config.DefaultHiddifyOptions()
	_, err := StartService(context.Background(), &StartRequest{
		ConfigContent: `{"outbounds":[{"type":"direct","tag":"node"}]}`,
	})
	if err == nil || !strings.Contains(err.Error(), "tunnel") {
		t.Errorf("StartService without a tunnel: %v", err)
	}
	if static.CoreState != CoreStates_STOPPED {
		t.Errorf("state is %v, want STOPPED", static.CoreState)
	}
}
