package hcore

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/hiddify/hiddify-core/v2/config"
	"github.com/hiddify/hiddify-core/v2/db"
	hcommon "github.com/hiddify/hiddify-core/v2/hcommon"
	"github.com/hiddify/hiddify-core/v2/raynurltest"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

func BuildConfigJson(ctx context.Context, in *StartRequest) (string, error) {
	Log(LogLevel_DEBUG, LogType_CORE, "Stating Service ")

	parsedContent, err := BuildConfig(ctx, in)
	if err != nil {
		return "", err
	}
	res, err := parsedContent.MarshalJSONContext(ctx)
	return string(res), err
}

func BuildConfig(ctx context.Context, in *StartRequest) (*option.Options, error) {
	Log(LogLevel_DEBUG, LogType_CORE, "Building Config...")

	readOpt := &config.ReadOptions{Content: in.ConfigContent, Path: in.ConfigPath}
	if !in.EnableRawConfig {
		// hcontent, err := json.MarshalIndent(static.HiddifyOptions, "", " ")
		// if err != nil {
		// 	return nil, err
		// }

		// Log(LogLevel_DEBUG, LogType_CORE, "Building config ", string(hcontent))
		// Log(LogLevel_DEBUG, LogType_CORE, "Building config ")

		// A registered platform interface means the tun is the platform's
		// (Network Extension, VpnService): the same test StartService uses to
		// hand that interface to sing-box. The builder needs to know, because
		// binding dials to a default interface only works when sing-box owns the
		// tun (config/platform_tun.go).
		ctx = config.WithPlatformTun(ctx, static.globalPlatformInterface != nil)
		return config.BuildConfig(ctx, static.HiddifyOptions, readOpt)
	}
	return config.ReadSingOptions(ctx, readOpt)

}

func (s *CoreService) Parse(ctx context.Context, in *ParseRequest) (*ParseResponse, error) {
	return Parse(raynurltest.Context(libbox.FromContext(ctx, nil)), in)
}

func Parse(ctx context.Context, in *ParseRequest) (*ParseResponse, error) {
	defer config.DeferPanicToError("parse", func(err error) {
		Log(LogLevel_FATAL, LogType_CONFIG, err.Error())
		StopAndAlert(MessageType_UNEXPECTED_ERROR, err.Error())
	})

	path := in.TempPath
	if path == "" {
		path = in.ConfigPath
	}

	config, err := config.ParseConfigBytes(ctx, &config.ReadOptions{Content: in.Content, Path: path}, true, static.HiddifyOptions, false)
	if err != nil {
		return &ParseResponse{
			ResponseCode: hcommon.ResponseCode_FAILED,
			Message:      err.Error(),
		}, err
	}
	if in.ConfigPath != "" {
		err = os.WriteFile(in.ConfigPath, config, 0o644)
		if err != nil {
			return &ParseResponse{
				ResponseCode: hcommon.ResponseCode_FAILED,
				Message:      err.Error(),
			}, err
		}
	}
	return &ParseResponse{
		ResponseCode: hcommon.ResponseCode_OK,
		Content:      string(config),
		Message:      "",
	}, err
}

func (s *CoreService) ChangeHiddifySettings(ctx context.Context, in *ChangeHiddifySettingsRequest) (*CoreInfoResponse, error) {
	return ChangeHiddifySettings(in, true)
}

// ChangeHiddifySettings replaces the options every later start is built from,
// and saves them for a process the app doesn't start: the quick-settings tile,
// always-on, iOS on-demand.
//
// Settings that don't parse change nothing. The options used to be reset to the
// defaults first, and the defaults have no tun.
func ChangeHiddifySettings(in *ChangeHiddifySettingsRequest, insert bool) (*CoreInfoResponse, error) {
	options := config.DefaultHiddifyOptions()
	if in.HiddifySettingsJson != "" {
		if err := json.Unmarshal([]byte(in.HiddifySettingsJson), options); err != nil {
			return nil, err
		}
		if options.Warp.WireguardConfigStr != "" {
			if err := json.Unmarshal([]byte(options.Warp.WireguardConfigStr), &options.Warp.WireguardConfig); err != nil {
				return nil, err
			}
		}
		if options.Warp2.WireguardConfigStr != "" {
			if err := json.Unmarshal([]byte(options.Warp2.WireguardConfigStr), &options.Warp2.WireguardConfig); err != nil {
				return nil, err
			}
		}
	}
	static.HiddifyOptions = options
	switch options.LogLevel {
	case "debug":
		static.logLevel = LogLevel_DEBUG
	case "info":
		static.logLevel = LogLevel_INFO
	case "warn":
		static.logLevel = LogLevel_WARNING
	case "error":
		static.logLevel = LogLevel_ERROR
	case "fatal":
		static.logLevel = LogLevel_FATAL
	case "trace":
		static.logLevel = LogLevel_TRACE
	default:
		static.logLevel = LogLevel_INFO
	}
	static.debug = static.debug || static.logLevel <= LogLevel_DEBUG

	if insert && in.HiddifySettingsJson != "" {
		err := db.GetTable[hcommon.AppSettings]().UpdateInsert(&hcommon.AppSettings{
			Id:    "HiddifySettingsJson",
			Value: in.HiddifySettingsJson,
		})
		static.settingsUnsaved = err != nil
		if err != nil {
			Log(LogLevel_WARNING, LogType_CORE, fmt.Sprintf("the settings are applied but could not be saved: %v", err))
		}
	}
	return &CoreInfoResponse{}, nil
}

// savedSettings reads what the last ChangeHiddifySettings saved. A first run has
// nothing saved, which is not an error.
func savedSettings() (string, error) {
	row, err := db.GetTable[hcommon.AppSettings]().Get("HiddifySettingsJson")
	if err != nil || row == nil {
		return "", err
	}
	saved, _ := row.Value.(string)
	return saved, nil
}

// restoreSettings applies the saved settings when a core is set up.
//
// On Android the app and the VPN service share this process, and the service
// sets its core up AFTER the app has applied the settings for this connect. So
// whatever goes wrong here must leave those alone. Falling back to the defaults
// over them, which have no tun, made the app say "Connected" with no VPN for as
// long as the database stayed unreadable (up to 1.6.7). The defaults are for a
// process that has nothing else, and requireTun stops those from starting on a
// phone.
func restoreSettings(load func() (string, error)) {
	saved, err := load()
	if static.settingsUnsaved && static.HiddifyOptions != nil {
		return
	}
	if err == nil && saved != "" {
		if _, err = ChangeHiddifySettings(&ChangeHiddifySettingsRequest{HiddifySettingsJson: saved}, false); err == nil {
			return
		}
	}
	if static.HiddifyOptions != nil {
		if err != nil {
			Log(LogLevel_WARNING, LogType_CORE, fmt.Sprintf("keeping the settings already applied; the saved ones can't be read: %v", err))
		}
		return
	}
	if _, err := ChangeHiddifySettings(&ChangeHiddifySettingsRequest{}, false); err != nil {
		Log(LogLevel_ERROR, LogType_CORE, E.Cause(err, "ChangeHiddifySettings").Error())
	}
}

func (s *CoreService) GenerateConfig(ctx context.Context, in *GenerateConfigRequest) (*GenerateConfigResponse, error) {
	return GenerateConfig(raynurltest.Context(libbox.FromContext(ctx, nil)), in)
}

func GenerateConfig(ctx context.Context, in *GenerateConfigRequest) (*GenerateConfigResponse, error) {
	defer config.DeferPanicToError("generateConfig", func(err error) {
		Log(LogLevel_FATAL, LogType_CONFIG, err.Error())
		StopAndAlert(MessageType_UNEXPECTED_ERROR, err.Error())
	})
	if static.HiddifyOptions == nil {
		static.HiddifyOptions = config.DefaultHiddifyOptions()
	}
	config, err := config.ParseBuildConfigBytes(ctx, static.HiddifyOptions, &config.ReadOptions{Path: in.Path})
	if err != nil {
		return nil, err
	}

	return &GenerateConfigResponse{
		ConfigContent: string(config),
	}, nil
}

// `removeTunnelIfNeeded` was here. It stripped the TUN inbound from a built config
// when hutils.TunAllowed() was false (non-admin Windows, non-root Linux), returning
// the removed options so a privileged helper could set the tunnel up out of process.
// It had no callers anywhere in the tree.
//
// Removed rather than wired up, because silently dropping the TUN inbound is exactly
// the failure this client was hardened against: it leaves the core with nothing
// claiming the routing table while the UI still reports Connected — the same leak
// that made `tun` the forced service mode. If the unprivileged-desktop case is ever
// handled, it must fail loudly or hand off to the tunnel service, not degrade to a
// bare loopback proxy.
