package runner

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/client"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/collector"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

type fakeAPI struct {
	mu         sync.Mutex
	registers  int
	failReg    int
	cfg        protocol.ConfigResponse
	configs    int
	jobs       []protocol.Job
	uploads    map[string][]protocol.ResultUpload
	jobResults map[string]protocol.JobResult
}

func (f *fakeAPI) Register(ctx context.Context, req protocol.RegisterRequest) (*protocol.RegisterResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.registers++
	if f.registers <= f.failReg {
		return nil, &client.APIError{Code: 503}
	}
	return &protocol.RegisterResponse{AgentID: "a1", PollInterval: 1, ConfigVersion: f.cfg.ConfigVersion}, nil
}

func (f *fakeAPI) Poll(ctx context.Context) (*protocol.PollResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	jobs := f.jobs
	return &protocol.PollResponse{ConfigVersion: f.cfg.ConfigVersion, Jobs: jobs}, nil
}

func (f *fakeAPI) Config(ctx context.Context) (*protocol.ConfigResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.configs++
	c := f.cfg
	return &c, nil
}

func (f *fakeAPI) PostResults(ctx context.Context, id string, r protocol.ResultUpload) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uploads[id] = append(f.uploads[id], r)
	return nil
}

func (f *fakeAPI) PostJobResult(ctx context.Context, id string, r protocol.JobResult) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobResults[id] = r
	f.jobs = nil // server stops handing out the job once answered
	return nil
}

type fakeColl struct{ fail bool }

func (c fakeColl) Test(context.Context) (*protocol.TestResult, error) {
	if c.fail {
		return nil, errors.New("unreachable")
	}
	return &protocol.TestResult{Version: "1", Message: "ok", Warnings: []string{}}, nil
}
func (fakeColl) Inventory(context.Context) ([]protocol.Record, error) {
	return []protocol.Record{{ExternalID: "x", Type: "server", Name: "x"}}, nil
}
func (fakeColl) Status(context.Context) ([]protocol.Status, error) {
	panic("boom") // must be contained
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

func TestRunner(t *testing.T) {
	api := &fakeAPI{
		failReg: 0,
		cfg: protocol.ConfigResponse{ConfigVersion: "v1", Sources: []protocol.Source{
			{ID: "s1", Name: "lan", Kind: "fake", Enabled: true, InventoryInterval: 3600, StatusInterval: 120},
			{ID: "s2", Name: "off", Kind: "fake", Enabled: false, Options: map[string]string{"fail": "1"}},
			{ID: "s3", Name: "unknown", Kind: "nope", Enabled: true},
		}},
		jobs:       []protocol.Job{{ID: "j1", ConnectorID: "s2", Type: "test"}, {ID: "j2", ConnectorID: "zzz", Type: "run"}},
		uploads:    map[string][]protocol.ResultUpload{},
		jobResults: map[string]protocol.JobResult{},
	}
	factories := map[string]collector.Factory{"fake": func(src protocol.Source, _ *slog.Logger) (collector.Collector, error) {
		return fakeColl{fail: src.Options["fail"] == "1"}, nil
	}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := New(api, log, factories, protocol.RegisterRequest{Name: "t", Protocol: protocol.Version}, Options{MinPollInterval: 50 * time.Millisecond, MaxStartDelay: time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = r.Run(ctx); close(done) }()

	waitFor(t, func() bool {
		api.mu.Lock()
		defer api.mu.Unlock()
		return len(api.uploads["s1"]) >= 2 && len(api.jobResults) == 2
	})
	api.mu.Lock()
	inv, st := api.uploads["s1"][0], api.uploads["s1"][1]
	if inv.Type != "inventory" || len(inv.Records) != 1 || inv.Error != "" {
		t.Errorf("bad inventory upload %+v", inv)
	}
	if st.Type != "status" || st.Error == "" {
		t.Errorf("status panic not reported: %+v", st)
	}
	if len(api.uploads["s2"]) != 0 {
		t.Error("disabled source must not be scheduled")
	}
	if jr := api.jobResults["j1"]; jr.OK || jr.Error != "unreachable" {
		t.Errorf("bad test job result %+v", jr)
	}
	if jr := api.jobResults["j2"]; jr.OK || jr.Error == "" {
		t.Errorf("unknown source job must fail: %+v", jr)
	}
	api.mu.Unlock()

	// A config change restarts only the changed source.
	api.mu.Lock()
	api.cfg = protocol.ConfigResponse{ConfigVersion: "v2", Sources: api.cfg.Sources[:1]}
	api.mu.Unlock()
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.cfgVer == "v2" && len(r.sources) == 1
	})
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("runner did not stop")
	}
}

func TestRegisterRetries(t *testing.T) {
	api := &fakeAPI{failReg: 1, uploads: map[string][]protocol.ResultUpload{}, jobResults: map[string]protocol.JobResult{}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := New(api, log, nil, protocol.RegisterRequest{}, Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	resp, ok := r.register(ctx)
	if !ok || resp.AgentID != "a1" || api.registers != 2 {
		t.Fatal(resp, ok, api.registers)
	}
}
