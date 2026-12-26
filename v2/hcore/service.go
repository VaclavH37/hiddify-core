package hcore

import (
	"context"
	"github.com/hiddify/hiddify-core/v2/raynurltest"

	box "github.com/sagernet/sing-box"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing-box/experimental/clashapi"
	"github.com/sagernet/sing-box/experimental/clashapi/trafficontrol"
	"github.com/sagernet/sing-box/option"
)

func NewService(ctx context.Context, options option.Options) (*daemon.StartedService, error) {
	ctx = raynurltest.Context(ctx)

	// ctx = filemanager.WithDefault(ctx, sWorkingPath, sTempPath, sUserID, sGroupID)
	logInterface := LogInterface{}
	bopts := daemon.ServiceOptions{
		Context:     ctx,
		Debug:       static.debug,
		LogMaxLines: 100,
		// Options:           *options,
		Handler: &logInterface,
		ExtraServices: []adapter.LifecycleService{
			&hiddifyMainServiceManager{},
		},
	}
	err := raynurltest.CheckConfigOptions(&options)
	if err != nil {
		return nil, err
	}
	instance := daemon.NewStartedService(bopts)

	// for i := 0; i < 10; i++ {
	// 	if hutils.IsPortInUse(options.Inbounds[0].SocksOptions.ListenPort) {
	// 		<-time.After(100 * time.Millisecond)
	// 	}
	// }

	if err := instance.StartOrReloadServiceOptions(options); err != nil {
		// Nobody else holds this service, so it is closed here or never. A box
		// that failed to start has already closed itself (box.Start), and
		// CloseService refuses a service in the FATAL state, so what this ends
		// is the observer goroutines NewStartedService started.
		CloseStartedService(instance)
		return nil, err
	}

	// instance.GetInstance().AddPostService("hiddifyMainServiceManager", &hiddifyMainServiceManager{})

	// if err := startCommandServer(instance); err != nil {
	// 	return errorWrapper(MessageType_START_COMMAND_SERVER, err)
	// }

	return instance, nil
}

// CloseStartedService stops ss and ends its observer goroutines; call it
// wherever a service is dropped, never ss.CloseService() alone.
//
// daemon.NewStartedService starts five observer goroutines (status, log,
// URL test, clash mode, connection events) that only Close ends. CloseService
// stops the box and nothing else, so every start used to leave five behind: on
// stop, on a start that failed, and in the side instances and the tunnel
// service. Close is safe after a failed CloseService and on a service that was
// never started.
//
// It also ends the goroutine reading each tun, which closing the tun does not:
// see tunReaderStops.
func CloseStartedService(ss *daemon.StartedService) error {
	stopReaders := tunReaderStops(ss)
	err := ss.CloseService()
	for _, stop := range stopReaders {
		stop()
	}
	ss.Close()
	return err
}

func (h *HiddifyInstance) UrlTestHistory() *urltest.HistoryStorage {

	ins := h.Instance()
	if ins == nil {
		return nil
	}
	return ins.UrlTestHistory()
}

func (h *HiddifyInstance) Box() *box.Box {
	ins := h.Instance()
	if ins == nil {
		return nil
	}
	return ins.Box()
}

func (h *HiddifyInstance) Instance() *daemon.Instance {
	ss := h.StartedService
	if ss == nil {
		return nil
	}
	return ss.Instance()

}

func (h *HiddifyInstance) Context() context.Context {
	ins := h.Instance()
	if ins == nil {
		return nil
	}
	return ins.Context()
}

func (h *HiddifyInstance) TrafficManager() *trafficontrol.Manager {
	if ins := h.Instance(); ins != nil {
		if s := ins.ClashServer(); s != nil {
			return s.(*clashapi.Server).TrafficManager()
		}
	}
	return nil
}
