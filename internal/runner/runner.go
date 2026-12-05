// Package runner is the agent's control loop: register, poll, fetch the
// configuration when its version changes, schedule every source on its own
// timers, execute jobs and upload the results.
package runner

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/client"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/collector"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/health"
	"github.com/Horizon-Labs-hlabs/netventory-agent/internal/protocol"
)

// API is the subset of the netventory client the runner needs.
type API interface {
	Register(ctx context.Context, req protocol.RegisterRequest) (*protocol.RegisterResponse, error)
	Poll(ctx context.Context) (*protocol.PollResponse, error)
	Config(ctx context.Context) (*protocol.ConfigResponse, error)
	PostResults(ctx context.Context, connectorID string, r protocol.ResultUpload) error
	PostJobResult(ctx context.Context, jobID string, r protocol.JobResult) error
}

// Options tune the runner; zero values mean production defaults.
type Options struct {
	Concurrency       int           // collector runs at the same time (default 2)
	MinPollInterval   time.Duration // lower bound for the server's poll interval (default 5s)
	MaxStartDelay     time.Duration // random stagger before a source's first run (default 15s)
	MinInventoryEvery time.Duration // default 5m
	MinStatusEvery    time.Duration // default 30s
	InventoryTimeout  time.Duration // default 1h
	StatusTimeout     time.Duration // default 10m
	TestTimeout       time.Duration // default 2m
	HealthFile        string        // empty disables the health file
	ShutdownTimeout   time.Duration // default 30s
}

func (o *Options) defaults() {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 2
	}
	def(&o.MinPollInterval, 5*time.Second)
	def(&o.MaxStartDelay, 15*time.Second)
	def(&o.MinInventoryEvery, 5*time.Minute)
	def(&o.MinStatusEvery, 30*time.Second)
	def(&o.InventoryTimeout, time.Hour)
	def(&o.StatusTimeout, 10*time.Minute)
	def(&o.TestTimeout, 2*time.Minute)
	def(&o.ShutdownTimeout, 30*time.Second)
}

const (
	defaultPoll      = 30 * time.Second
	maxPoll          = 15 * time.Minute
	defaultInventory = time.Hour
	defaultStatus    = 2 * time.Minute
	jobMemory        = time.Hour
)

type Runner struct {
	api       API
	log       *slog.Logger
	factories map[string]collector.Factory
	reg       protocol.RegisterRequest
	opt       Options
	sem       chan struct{}

	mu      sync.Mutex
	sources map[string]*source
	// invalid holds why a configured source could not be set up (for jobs).
	invalid   map[string]string
	jobs      map[string]time.Time // in flight (zero time) or finished at
	cfgVer    string
	cfgSeen   bool
	wg        sync.WaitGroup
	runCtx    context.Context
	healthErr bool
}

type source struct {
	src    protocol.Source
	hash   [32]byte
	coll   collector.Collector
	cancel context.CancelFunc
	inv    sync.Mutex // one inventory at a time per source
	stat   sync.Mutex // one status run at a time per source
}

func New(api API, log *slog.Logger, factories map[string]collector.Factory, reg protocol.RegisterRequest, opt Options) *Runner {
	opt.defaults()
	return &Runner{
		api:       api,
		log:       log,
		factories: factories,
		reg:       reg,
		opt:       opt,
		sem:       make(chan struct{}, opt.Concurrency),
		sources:   map[string]*source{},
		jobs:      map[string]time.Time{},
	}
}

// Run blocks until ctx is cancelled, then stops all sources and waits for
// running collectors (bounded by ShutdownTimeout).
func (r *Runner) Run(ctx context.Context) error {
	r.runCtx = ctx
	defer r.shutdown()
	for ctx.Err() == nil {
		reg, ok := r.register(ctx)
		if !ok {
			break
		}
		r.pollLoop(ctx, reg)
	}
	return nil
}

func (r *Runner) shutdown() {
	r.mu.Lock()
	for id, s := range r.sources {
		s.cancel()
		delete(r.sources, id)
	}
	r.mu.Unlock()
	done := make(chan struct{})
	go func() { r.wg.Wait(); close(done) }()
	select {
	case <-done:
		r.log.Info("stopped")
	case <-time.After(r.opt.ShutdownTimeout):
		r.log.Warn("shutdown timeout; abandoning running collectors")
	}
}

// register retries until it succeeds or ctx ends.
func (r *Runner) register(ctx context.Context) (*protocol.RegisterResponse, bool) {
	normal := client.Backoff{Min: 5 * time.Second, Max: 5 * time.Minute}
	for attempt := 0; ; attempt++ {
		resp, err := r.api.Register(ctx, r.reg)
		if err == nil {
			r.log.Info("registered", "agent_id", resp.AgentID, "poll_interval", resp.PollInterval, "config_version", resp.ConfigVersion)
			return resp, true
		}
		if ctx.Err() != nil {
			return nil, false
		}
		var wait time.Duration
		switch {
		case client.IsAgentDisabled(err):
			wait = client.Backoff{Min: time.Minute, Max: 30 * time.Minute}.Next(attempt)
			r.log.Warn("this agent is disabled in netventory; enable it under Agents", "retry_in", wait.Round(time.Second))
		case client.IsUnauthorized(err):
			wait = client.Backoff{Min: time.Minute, Max: 30 * time.Minute}.Next(attempt)
			r.log.Error("netventory rejected the agent token (NV_TOKEN); create or rotate the token in netventory under Agents", "status", client.StatusCode(err), "retry_in", wait.Round(time.Second))
		case client.IsIncompatible(err):
			wait = client.Jitter(time.Hour, 0.1)
			r.log.Error("agent protocol is not compatible with this netventory version; update the agent or netventory", "protocol", r.reg.Protocol, "status", client.StatusCode(err), "detail", err.Error(), "retry_in", wait.Round(time.Second))
		default:
			wait = normal.Next(attempt)
			r.log.Warn("register failed", "err", err, "retry_in", wait.Round(time.Second))
		}
		if !client.Sleep(ctx, wait) {
			return nil, false
		}
	}
}

func (r *Runner) pollLoop(ctx context.Context, reg *protocol.RegisterResponse) {
	interval := time.Duration(reg.PollInterval) * time.Second
	if interval <= 0 {
		interval = defaultPoll
	}
	interval = min(max(interval, r.opt.MinPollInterval), maxPoll)

	r.mu.Lock()
	r.cfgSeen = false // always fetch the configuration after (re-)registering
	r.mu.Unlock()

	errBackoff := client.Backoff{Min: interval, Max: 5 * time.Minute}
	failures := 0
	for ctx.Err() == nil {
		p, err := r.api.Poll(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			switch code := client.StatusCode(err); {
			case client.IsUnauthorized(err), code == 404, code == 410, client.IsIncompatible(err):
				r.log.Warn("poll rejected; registering again", "status", code)
				return
			}
			wait := errBackoff.Next(failures)
			failures++
			r.log.Warn("poll failed", "err", err, "retry_in", wait.Round(time.Second))
			client.Sleep(ctx, wait)
			continue
		}
		failures = 0
		if p.PollInterval > 0 {
			interval = min(max(time.Duration(p.PollInterval)*time.Second, r.opt.MinPollInterval), maxPoll)
		}
		r.writeHealth(interval)

		r.mu.Lock()
		need := !r.cfgSeen || p.ConfigVersion != r.cfgVer
		r.mu.Unlock()
		if need {
			r.refreshConfig(ctx)
		}
		for _, j := range p.Jobs {
			r.startJob(ctx, j)
		}
		client.Sleep(ctx, client.Jitter(interval, 0.1))
	}
}

func (r *Runner) writeHealth(interval time.Duration) {
	if r.opt.HealthFile == "" {
		return
	}
	if err := health.Write(r.opt.HealthFile, time.Now(), interval); err != nil {
		if !r.healthErr {
			r.log.Warn("cannot write health file; the container healthcheck will report unhealthy (mount a tmpfs on /tmp with read_only: true)", "file", r.opt.HealthFile, "err", err)
			r.healthErr = true
		}
		return
	}
	r.healthErr = false
}

func (r *Runner) refreshConfig(ctx context.Context) {
	cfg, err := r.api.Config(ctx)
	if err != nil {
		r.log.Warn("fetching configuration failed", "err", err)
		return
	}
	r.apply(ctx, cfg)
}

func sourceHash(s protocol.Source) [32]byte {
	b, _ := json.Marshal(s) // deterministic: map keys are sorted
	return sha256.Sum256(b)
}

// apply diffs the configuration against the running sources. Unchanged
// sources keep their timers; changed ones are restarted.
func (r *Runner) apply(ctx context.Context, cfg *protocol.ConfigResponse) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.invalid = map[string]string{}
	seen := map[string]bool{}
	for _, src := range cfg.Sources {
		if src.ID == "" || seen[src.ID] {
			continue
		}
		seen[src.ID] = true
		h := sourceHash(src)
		if cur, ok := r.sources[src.ID]; ok {
			if cur.hash == h {
				continue
			}
			cur.cancel()
			delete(r.sources, src.ID)
		}
		log := r.log.With("source", src.Name, "source_id", src.ID, "kind", src.Kind)
		f, ok := r.factories[src.Kind]
		if !ok {
			log.Warn("unsupported source kind; ignored")
			continue
		}
		coll, err := f(src, log)
		if err != nil {
			log.Error("invalid source configuration", "err", err)
			r.invalid[src.ID] = "invalid configuration: " + err.Error()
			r.goUpload(src.ID, protocol.ResultUpload{Type: protocol.ResultInventory, StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(), Error: "invalid configuration: " + err.Error()})
			continue
		}
		sctx, cancel := context.WithCancel(ctx)
		s := &source{src: src, hash: h, coll: coll, cancel: cancel}
		r.sources[src.ID] = s
		if src.Enabled {
			log.Info("source scheduled", "inventory_interval", src.InventoryInterval, "status_interval", src.StatusInterval)
			r.wg.Add(1)
			go func() {
				defer r.wg.Done()
				r.schedule(sctx, s, log)
			}()
		}
	}
	for id, s := range r.sources {
		if !seen[id] {
			s.cancel()
			delete(r.sources, id)
			r.log.Info("source removed", "source_id", id)
		}
	}
	r.cfgVer, r.cfgSeen = cfg.ConfigVersion, true
}

func (r *Runner) goUpload(id string, up protocol.ResultUpload) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		if err := r.api.PostResults(r.runCtx, id, up); err != nil {
			r.log.Warn("uploading result failed", "source_id", id, "err", err)
		}
	}()
}

func interval(sec int, def, lower time.Duration) time.Duration {
	d := time.Duration(sec) * time.Second
	if sec <= 0 {
		d = def
	}
	return max(d, lower)
}

func (r *Runner) schedule(ctx context.Context, s *source, log *slog.Logger) {
	invEvery := interval(s.src.InventoryInterval, defaultInventory, r.opt.MinInventoryEvery)
	statEvery := interval(s.src.StatusInterval, defaultStatus, r.opt.MinStatusEvery)
	if !client.Sleep(ctx, client.Jitter(r.opt.MaxStartDelay/2, 1)) {
		return
	}
	_ = r.inventory(ctx, s, log, false) // errors are logged and uploaded
	_ = r.status(ctx, s, log, false)
	invT := time.NewTimer(client.Jitter(invEvery, 0.05))
	statT := time.NewTimer(client.Jitter(statEvery, 0.05))
	defer invT.Stop()
	defer statT.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-invT.C:
			_ = r.inventory(ctx, s, log, false)
			invT.Reset(client.Jitter(invEvery, 0.05))
		case <-statT.C:
			_ = r.status(ctx, s, log, false)
			statT.Reset(client.Jitter(statEvery, 0.05))
		}
	}
}

// acquire takes a global concurrency slot.
func (r *Runner) acquire(ctx context.Context) bool {
	select {
	case r.sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (r *Runner) release() { <-r.sem }

// inventory runs and uploads one inventory. With wait=false an inventory that
// is still running for the source makes this call a no-op.
func (r *Runner) inventory(ctx context.Context, s *source, log *slog.Logger, wait bool) error {
	if wait {
		s.inv.Lock()
	} else if !s.inv.TryLock() {
		log.Debug("inventory still running; skipped")
		return nil
	}
	defer s.inv.Unlock()
	if !r.acquire(ctx) {
		return ctx.Err()
	}
	defer r.release()
	started := time.Now().UTC()
	cctx, cancel := context.WithTimeout(ctx, r.opt.InventoryTimeout)
	var extras collector.Extras
	recs, err := safeRun(func() ([]protocol.Record, error) {
		if ec, ok := s.coll.(collector.ExtrasCollector); ok {
			var recs []protocol.Record
			var err error
			recs, extras, err = ec.InventoryWithExtras(cctx)
			return recs, err
		}
		return s.coll.Inventory(cctx)
	})
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	up := protocol.ResultUpload{Type: protocol.ResultInventory, StartedAt: started, FinishedAt: time.Now().UTC(), Records: recs}
	if err == nil {
		up.DNS, up.Vulns, up.VulnsError = extras.DNS, extras.Vulns, extras.VulnsError
		if extras.VulnsError != "" {
			log.Warn("vulnerabilities could not be fetched", "err", extras.VulnsError)
		}
	}
	if up.Records == nil {
		up.Records = []protocol.Record{}
	}
	if err != nil {
		up.Error = err.Error()
		log.Warn("inventory failed", "err", err, "records", len(recs))
	} else {
		log.Info("inventory done", "records", len(recs), "took", time.Since(started).Round(time.Millisecond).String())
	}
	if uerr := r.api.PostResults(r.runCtx, s.src.ID, up); uerr != nil {
		logUploadErr(log, "inventory", uerr)
		return errors.Join(err, uerr)
	}
	return err
}

func (r *Runner) status(ctx context.Context, s *source, log *slog.Logger, wait bool) error {
	if wait {
		s.stat.Lock()
	} else if !s.stat.TryLock() {
		log.Debug("status still running; skipped")
		return nil
	}
	defer s.stat.Unlock()
	if !r.acquire(ctx) {
		return ctx.Err()
	}
	defer r.release()
	started := time.Now().UTC()
	cctx, cancel := context.WithTimeout(ctx, r.opt.StatusTimeout)
	sts, err := safeRun(func() ([]protocol.Status, error) { return s.coll.Status(cctx) })
	cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	up := protocol.ResultUpload{Type: protocol.ResultStatus, StartedAt: started, FinishedAt: time.Now().UTC(), Statuses: sts}
	if up.Statuses == nil {
		up.Statuses = []protocol.Status{}
	}
	if err != nil {
		up.Error = err.Error()
		log.Warn("status failed", "err", err)
	} else {
		log.Debug("status done", "statuses", len(sts))
	}
	if uerr := r.api.PostResults(r.runCtx, s.src.ID, up); uerr != nil {
		logUploadErr(log, "status", uerr)
		return errors.Join(err, uerr)
	}
	return err
}

func logUploadErr(log *slog.Logger, kind string, err error) {
	if client.IsSourceDisabled(err) {
		log.Info("source is disabled in netventory; " + kind + " result discarded")
		return
	}
	log.Warn("uploading "+kind+" failed", "err", err)
}

// safeRun turns a collector panic into an error so one faulty device cannot
// take the whole agent down.
func safeRun[T any](fn func() (T, error)) (out T, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("collector panic: %v", p)
		}
	}()
	return fn()
}

func (r *Runner) startJob(ctx context.Context, j protocol.Job) {
	if j.ID == "" {
		return
	}
	r.mu.Lock()
	now := time.Now()
	for id, t := range r.jobs {
		if !t.IsZero() && now.Sub(t) > jobMemory {
			delete(r.jobs, id)
		}
	}
	if _, dup := r.jobs[j.ID]; dup {
		r.mu.Unlock()
		return
	}
	r.jobs[j.ID] = time.Time{}
	r.mu.Unlock()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		res := r.runJob(ctx, j)
		if ctx.Err() != nil {
			r.mu.Lock()
			delete(r.jobs, j.ID) // let a restarted agent pick it up again
			r.mu.Unlock()
			return
		}
		if err := r.api.PostJobResult(r.runCtx, j.ID, res); err != nil {
			r.log.Warn("reporting job result failed", "job", j.ID, "err", err)
			r.mu.Lock()
			delete(r.jobs, j.ID) // retry on the next poll
			r.mu.Unlock()
			return
		}
		r.mu.Lock()
		r.jobs[j.ID] = time.Now()
		r.mu.Unlock()
	}()
}

func (r *Runner) lookup(id string) *source {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sources[id]
}

func (r *Runner) runJob(ctx context.Context, j protocol.Job) protocol.JobResult {
	s := r.lookup(j.ConnectorID)
	if s == nil {
		// The job may refer to a source added after our last config fetch.
		r.refreshConfig(ctx)
		s = r.lookup(j.ConnectorID)
	}
	log := r.log.With("job", j.ID, "type", j.Type, "source_id", j.ConnectorID)
	if s == nil {
		r.mu.Lock()
		reason := r.invalid[j.ConnectorID]
		r.mu.Unlock()
		if reason != "" {
			log.Warn("job for a source that could not be set up", "err", reason)
			return protocol.JobResult{Error: reason}
		}
		log.Warn("job for unknown source")
		return protocol.JobResult{Error: "source is not configured on this agent or has an unsupported kind"}
	}
	log = log.With("source", s.src.Name)
	log.Info("job started")
	switch j.Type {
	case protocol.JobTest:
		cctx, cancel := context.WithTimeout(ctx, r.opt.TestTimeout)
		defer cancel()
		tr, err := safeRun(func() (*protocol.TestResult, error) { return s.coll.Test(cctx) })
		if err != nil {
			log.Info("test failed", "err", err)
			return protocol.JobResult{Error: err.Error(), Test: tr}
		}
		return protocol.JobResult{OK: true, Test: tr}
	case protocol.JobRun:
		ierr := r.inventory(ctx, s, log, true)
		serr := r.status(ctx, s, log, true)
		if err := errors.Join(ierr, serr); err != nil {
			return protocol.JobResult{Error: err.Error()}
		}
		return protocol.JobResult{OK: true}
	default:
		return protocol.JobResult{Error: fmt.Sprintf("unsupported job type %q", j.Type)}
	}
}
