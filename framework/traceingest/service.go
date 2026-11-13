package traceingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/logstore"
)

var (
	// ErrUnauthorized is returned when dashboard auth is on and a request carries no valid credential.
	ErrUnauthorized = errors.New("dashboard credentials are missing or not valid")
	// ErrForbidden is returned when a scoped credential names a project it may not write to.
	ErrForbidden = errors.New("this credential cannot write to this project")
	// ErrRateLimited is returned when spans arrive faster than the configured cap.
	ErrRateLimited = errors.New("trace ingest is over its span rate limit")
	// ErrBatchOverRateLimit is returned when one request holds more spans than the per-second cap
	// allows at all. Retrying it cannot succeed: the SDK must send smaller batches.
	ErrBatchOverRateLimit = errors.New("request holds more spans than the per-second span cap")
	// ErrClosed is returned once the service has been closed.
	ErrClosed = errors.New("trace ingest is closed")
	// ErrProjectNotFound is returned by FindProject when the request names no existing project.
	ErrProjectNotFound = errors.New("trace project does not exist")
	// ErrPartIdentityUnavailable is returned while part hooks are registered and the shared part
	// identity key could not be loaded. The request is not stored, and the SDK retries it.
	ErrPartIdentityUnavailable = errors.New("the trace part identity key is not available")
)

// ConfigStore is the part of the config store the ingest path reads and writes.
type ConfigStore interface {
	GetTraceProject(ctx context.Context, id string) (*tables.TableTraceProject, error)
	GetTraceProjectByName(ctx context.Context, name string) (*tables.TableTraceProject, error)
	CreateTraceProject(ctx context.Context, project *tables.TableTraceProject) error
}

// Config tunes the ingest path. The zero value is usable.
type Config struct {
	// CommitWindow is an extra wait for more requests before a batch is written (see commitLoop).
	CommitWindow time.Duration
	// MaxBatchParts caps one commit. A request is never split across commits.
	MaxBatchParts int
	// RollupInterval is how often traces marked dirty get their rollup rebuilt.
	RollupInterval time.Duration
	// PartRetention is how long a received part is kept for refolds. A span outlives its parts.
	PartRetention time.Duration
	// MaxSpansPerSecond caps ingest across all callers. Zero means no cap.
	MaxSpansPerSecond int
	// PartIdentityKey keys part ids while part hooks are registered (see partIdentityKey).
	PartIdentityKey []byte
	// LoadPartIdentityKey loads that key on first use when PartIdentityKey is not set.
	LoadPartIdentityKey func(ctx context.Context) ([]byte, error)
	// DefaultProjectName is the project a request that names none goes to. It is created on first use.
	DefaultProjectName string
	// RetentionDays returns the default trace retention, for projects that set none. Zero keeps forever.
	RetentionDays func() int
	// ContentLoggingDisabled reports the global content switch. When on, no span content is stored.
	ContentLoggingDisabled func() bool
	// Pricer estimates the cost of spans whose SDK sent none. Nil leaves them unpriced.
	Pricer Pricer
}

func (c Config) withDefaults() Config {
	if c.MaxBatchParts <= 0 {
		c.MaxBatchParts = 2000
	}
	if c.RollupInterval <= 0 {
		c.RollupInterval = 250 * time.Millisecond
	}
	if c.PartRetention <= 0 {
		c.PartRetention = 7 * 24 * time.Hour
	}
	if c.DefaultProjectName == "" {
		c.DefaultProjectName = DefaultProjectName
	}
	return c
}

// DefaultProjectName is the project traces go to when the SDK names none.
const DefaultProjectName = "default"

// Principal is who an ingest request acts as. SDKs authenticate with the dashboard's own
// credentials, which act as the admin: every project, created on first use. Enterprise can narrow a
// principal to some projects, for a scoped API key.
type Principal struct {
	// ProjectIDs are the projects a scoped principal may write to. Ignored when AllProjects is set.
	ProjectIDs        []string
	LogContent        bool
	CanCreateProjects bool
	AllProjects       bool
}

// AdminPrincipal is the principal of a request that passed dashboard auth, or of any request when
// dashboard auth is off.
func AdminPrincipal() *Principal {
	return &Principal{LogContent: true, CanCreateProjects: true, AllProjects: true}
}

// Allows reports whether the principal may read and write the project.
func (p *Principal) Allows(projectID string) bool { return p.allows(projectID) }

func (p *Principal) allows(projectID string) bool {
	if p.AllProjects {
		return true
	}
	for _, id := range p.ProjectIDs {
		if id == projectID {
			return true
		}
	}
	return false
}

// SpanHook runs on every folded span before it is stored. The gateway matcher and the cost
// resolver are hooks.
type SpanHook func(ctx context.Context, span *logstore.TraceSpan)

// Service is the ingest path shared by every vendor adapter.
type Service struct {
	store  logstore.TraceStore
	config ConfigStore
	cfg    Config
	logger schemas.Logger
	hooks  []SpanHook
	pricer Pricer
	// partHooks run on each received part before it is stored; traceHooks on each completed trace.
	partHooks  []PartHook
	traceHooks []TraceHook
	export     *exportState
	// partKey is the part identity key in use: Config.PartIdentityKey, or the one loaded on demand.
	partKey atomic.Pointer[[]byte]

	requests chan *commitRequest
	done     chan struct{}
	exited   chan struct{} // closed when the committer has drained and returned
	wg       sync.WaitGroup
	closing  sync.Once
	// sendMu orders sends on requests with Close: a sender holds it for reading while it checks
	// closed and sends, and Close sets closed under the write lock, so every request accepted
	// before Close is in the channel when the committer drains it. StartRollups checks closed
	// under it too, so no worker starts after Close.
	sendMu sync.RWMutex
	closed bool
	// rollupStart starts the rollup worker once; see StartRollups.
	rollupStart sync.Once

	mu sync.Mutex
	// spanWriteMu serializes the fold commit with enrichment writes. See write and updateEnrichment.
	spanWriteMu sync.Mutex
	projects    map[string]cachedProject
	// projectsGen counts InvalidateProjects calls. A project read publishes to the cache only when
	// no invalidation ran while it was reading, so a copy older than an edit is never cached.
	projectsGen uint64
	rate        rateWindow
	// retries schedules another look at traces whose calls are not all linked yet.
	retries map[logstore.TraceKey]matchRetry
}

type cachedProject struct {
	project *tables.TableTraceProject
	expires time.Time
}

type matchRetry struct {
	attempt int
	at      time.Time
	final   bool // the last refresh after every link was final, not a retry for an unlinked call
}

type rateWindow struct {
	second int64
	count  int
}

type commitRequest struct {
	parts   []*logstore.TraceSpanPart
	spans   []*SpanPart               // same order as parts
	project *tables.TableTraceProject // the project the request was resolved against
	hidden  bool
	result  chan error
}

const projectCacheTTL = 30 * time.Second

// NewService builds the ingest service and starts its committer. The rollup worker starts with
// StartRollups, so hooks and the exporter registered before it see every trace.
func NewService(store logstore.TraceStore, config ConfigStore, cfg Config, logger schemas.Logger) *Service {
	s := &Service{
		store: store, config: config, cfg: cfg.withDefaults(), logger: logger, pricer: cfg.Pricer,
		requests: make(chan *commitRequest, 1024), done: make(chan struct{}), exited: make(chan struct{}),
		projects: make(map[string]cachedProject),
		retries:  make(map[logstore.TraceKey]matchRetry),
	}
	if len(s.cfg.PartIdentityKey) > 0 {
		s.partKey.Store(&s.cfg.PartIdentityKey)
	}
	s.wg.Add(1)
	go s.commitLoop()
	return s
}

// partIdentityKey returns the key part ids are keyed with, loading it when it is loaded on demand.
// Nil with no error means ids are not keyed.
//
// While part hooks are registered, each part's id is an HMAC of the part as received, before the
// hooks rewrite it: a retried part keeps its id when the hooks' output changes, and the id is no
// plain hash of content the hooks removed. Config.PartIdentityKey sets the key; otherwise
// Config.LoadPartIdentityKey loads it on the first request that runs part hooks. Until a load
// succeeds those requests are refused with ErrPartIdentityUnavailable, so no part is stored under an
// id other nodes would not give it. Each refused request tries the load again; the first key loaded
// is kept.
func (s *Service) partIdentityKey(ctx context.Context) ([]byte, error) {
	if key := s.partKey.Load(); key != nil {
		return *key, nil
	}
	if s.cfg.LoadPartIdentityKey == nil {
		return nil, nil
	}
	key, err := s.cfg.LoadPartIdentityKey(ctx)
	if err == nil && len(key) == 0 {
		err = errors.New("the loaded key is empty")
	}
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("traceingest: refusing hooked ingest until the part identity key loads: %v", err)
		}
		return nil, fmt.Errorf("%w: %v", ErrPartIdentityUnavailable, err)
	}
	// Concurrent first loads read the same stored key; the first one stored is kept.
	s.partKey.CompareAndSwap(nil, &key)
	return *s.partKey.Load(), nil
}

// StartRollups starts the rollup worker, once. Call it when boot has registered its hooks and the
// exporter, which the worker reads without a lock: a trace waiting for a rollup when the service was
// built (marked dirty before a restart) then reaches every hook, and no registration runs beside the
// worker. The first request starts it too, for a caller that never calls it.
func (s *Service) StartRollups() {
	s.rollupStart.Do(func() {
		s.sendMu.Lock()
		defer s.sendMu.Unlock()
		if s.closed {
			return
		}
		s.wg.Add(1)
		go s.rollupLoop()
	})
}

// AddSpanHook registers a hook. Call it before the first request.
func (s *Service) AddSpanHook(hook SpanHook) {
	s.hooks = append(s.hooks, hook)
}

// PartHook runs on every received span part before anything of it is stored, the kept raw part
// included. It may rewrite the part's content: the enterprise build masks content this way. On a
// request whose content is not stored, it runs after the input, output and expected value are cleared,
// so it still rewrites the metadata that is kept.
type PartHook func(ctx context.Context, project *tables.TableTraceProject, part *SpanPart)

// AddPartHook registers a part hook. Call it before StartRollups and the first request.
func (s *Service) AddPartHook(hook PartHook) {
	s.partHooks = append(s.partHooks, hook)
}

// TraceHook runs each time the rollup of a completed trace is rebuilt: once when the trace
// completes, and again when a late part changes it. It runs on the rollup loop, so a hook that does
// slow work (the enterprise build runs evaluators) hands it off.
type TraceHook func(ctx context.Context, trace *logstore.Trace)

// AddTraceHook registers a trace hook. Call it before StartRollups and the first request.
func (s *Service) AddTraceHook(hook TraceHook) {
	s.traceHooks = append(s.traceHooks, hook)
}

// traceRolledUp runs the trace hooks and the connector export on a trace whose rollup was rebuilt.
// A trace still arriving is left until it completes. It reports whether the export could not start,
// so the caller books another pass.
func (s *Service) traceRolledUp(ctx context.Context, trace *logstore.Trace) (exportPending bool) {
	if trace == nil || trace.InProgress {
		return false
	}
	for _, hook := range s.traceHooks {
		hook(ctx, trace)
	}
	return s.exportTrace(ctx, trace)
}

// Store returns the trace store the service writes to.
func (s *Service) Store() logstore.TraceStore { return s.store }

// Close stops the workers after the queued requests are written. No request is accepted once it
// has started.
func (s *Service) Close() {
	s.closing.Do(func() {
		s.sendMu.Lock()
		s.closed = true
		s.sendMu.Unlock()
		close(s.done)
	})
	s.wg.Wait()
	s.waitForExports()
}

// enqueue hands a request to the committer. It returns ErrClosed once Close has started; a request
// it accepted is always answered, by a commit or by the drain at shutdown.
func (s *Service) enqueue(ctx context.Context, request *commitRequest) error {
	s.sendMu.RLock()
	defer s.sendMu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	select {
	case s.requests <- request:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// InvalidateProjects drops every cached project, so an edit in the dashboard takes effect now.
func (s *Service) InvalidateProjects() {
	s.mu.Lock()
	clear(s.projects)
	s.projectsGen++
	s.mu.Unlock()
}

// ResolveProject finds the project a request names, by id or by name. An empty ref means the
// default project. A name that does not exist is created when the principal may create projects,
// which is how SDKs register a project on first use.
func (s *Service) ResolveProject(ctx context.Context, principal *Principal, ref string) (*tables.TableTraceProject, error) {
	return s.resolveProject(ctx, principal, ref, true)
}

// FindProject is ResolveProject for a read: it creates nothing and binds the key to nothing, and a
// project that does not exist is ErrProjectNotFound.
func (s *Service) FindProject(ctx context.Context, principal *Principal, ref string) (*tables.TableTraceProject, error) {
	return s.resolveProject(ctx, principal, ref, false)
}

func (s *Service) resolveProject(ctx context.Context, principal *Principal, ref string, create bool) (*tables.TableTraceProject, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" && !principal.AllProjects && len(principal.ProjectIDs) == 1 {
		ref = principal.ProjectIDs[0]
	}
	if ref == "" {
		ref = s.cfg.DefaultProjectName
	}
	now := time.Now()
	s.mu.Lock()
	cached, ok := s.projects[ref]
	gen := s.projectsGen
	s.mu.Unlock()
	var project *tables.TableTraceProject
	if ok && now.Before(cached.expires) {
		project = cached.project
	} else {
		var err error
		project, err = s.config.GetTraceProject(ctx, ref)
		if errors.Is(err, configstore.ErrNotFound) {
			project, err = s.config.GetTraceProjectByName(ctx, ref)
		}
		if errors.Is(err, configstore.ErrNotFound) {
			if !create {
				return nil, fmt.Errorf("%w: %q", ErrProjectNotFound, ref)
			}
			return s.createProject(ctx, principal, ref)
		}
		if err != nil {
			return nil, fmt.Errorf("failed to look up trace project: %w", err)
		}
		s.cacheProject(ref, project, gen, now)
	}
	if !principal.allows(project.ID) {
		return nil, ErrForbidden
	}
	return project, nil
}

// createProject makes the project a request named.
func (s *Service) createProject(ctx context.Context, principal *Principal, name string) (*tables.TableTraceProject, error) {
	// A principal scoped to some projects could never use one it creates, so it creates none.
	if !principal.CanCreateProjects || !principal.AllProjects {
		return nil, fmt.Errorf("%w: project %q does not exist", ErrForbidden, name)
	}
	project := &tables.TableTraceProject{Name: name}
	if err := s.config.CreateTraceProject(ctx, project); err != nil {
		if !errors.Is(err, configstore.ErrTraceProjectExists) {
			return nil, fmt.Errorf("failed to create trace project: %w", err)
		}
		// Another request created it first.
		existing, findErr := s.config.GetTraceProjectByName(ctx, name)
		if findErr != nil {
			return nil, fmt.Errorf("failed to look up trace project: %w", findErr)
		}
		project = existing
	}
	if !principal.allows(project.ID) {
		return nil, ErrForbidden
	}
	return project, nil
}

// allowRate counts spans against the per-second cap. A batch larger than the cap is refused
// outright, even in an empty window, since no wait would let it through.
func (s *Service) allowRate(spans int) error {
	if s.cfg.MaxSpansPerSecond <= 0 {
		return nil
	}
	if spans > s.cfg.MaxSpansPerSecond {
		return ErrBatchOverRateLimit
	}
	second := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rate.second != second {
		s.rate = rateWindow{second: second}
	}
	if s.rate.count+spans > s.cfg.MaxSpansPerSecond {
		return ErrRateLimited
	}
	s.rate.count += spans
	return nil
}

// Ingest stores span parts for one project and returns once they are committed. A nil error means
// the caller may acknowledge the SDK's request: the parts survive a restart.
func (s *Service) Ingest(ctx context.Context, principal *Principal, project *tables.TableTraceProject, source string, spans []*SpanPart) error {
	if len(spans) == 0 {
		return nil
	}
	if !principal.allows(project.ID) {
		return ErrForbidden
	}
	if err := s.allowRate(len(spans)); err != nil {
		return err
	}
	return s.ingest(ctx, principal, project, source, spans)
}

// Admit charges spans against the principal's rate limit once, for a request that then stores them
// in several groups with IngestAdmitted. Charging each group would let a retried request store the
// first group again and be refused on the next, every time.
func (s *Service) Admit(principal *Principal, spans int) error {
	if spans <= 0 {
		return nil
	}
	return s.allowRate(spans)
}

// IngestAdmitted is Ingest for spans already charged with Admit.
func (s *Service) IngestAdmitted(ctx context.Context, principal *Principal, project *tables.TableTraceProject, source string, spans []*SpanPart) error {
	if len(spans) == 0 {
		return nil
	}
	if !principal.allows(project.ID) {
		return ErrForbidden
	}
	return s.ingest(ctx, principal, project, source, spans)
}

func (s *Service) ingest(ctx context.Context, principal *Principal, project *tables.TableTraceProject, source string, spans []*SpanPart) error {
	s.StartRollups()
	hidden := !principal.LogContent || (s.cfg.ContentLoggingDisabled != nil && s.cfg.ContentLoggingDisabled())
	now := time.Now().UTC()
	partExpiry := now.Add(s.cfg.PartRetention)
	request := &commitRequest{project: project, hidden: hidden, result: make(chan error, 1)}
	var partKey []byte
	if len(s.partHooks) > 0 {
		var err error
		if partKey, err = s.partIdentityKey(ctx); err != nil {
			return err
		}
	}
	// Parts of one span in one request are a microsecond apart, in request order: the fold orders
	// a span's parts by receive time, and the request's own order is the order the SDK meant.
	perSpan := make(map[spanRef]int, len(spans))
	for _, span := range spans {
		if err := span.Validate(); err != nil {
			return err
		}
		ref := spanRef{project.ID, span.TraceID, span.SpanID}
		received := now.Add(time.Duration(perSpan[ref]) * time.Microsecond)
		perSpan[ref]++
		if hidden {
			span.hideContent()
		}
		var identity string
		if len(partKey) > 0 {
			var err error
			if identity, err = span.keyedIdentity(project.ID, partKey); err != nil {
				return err
			}
		}
		// The hooks also run on a request whose content is not stored: its metadata is still kept.
		for _, hook := range s.partHooks {
			hook(ctx, project, span)
		}
		stored, err := span.toStoredPart(project.ID, source, received, &partExpiry)
		if err != nil {
			return err
		}
		if identity != "" {
			stored.ID = identity
		}
		span.ReceivedAt, span.ID = received, stored.ID
		request.parts = append(request.parts, stored)
		request.spans = append(request.spans, span)
	}
	if err := s.enqueue(ctx, request); err != nil {
		return err
	}
	select {
	case err := <-request.result:
		return err
	case <-ctx.Done():
		// The commit may still land. The SDK retries, and a resent part is stored once.
		return ctx.Err()
	}
}

// Expiry is when a row of the project written at from stops being kept, nil for never: the
// project's own retention, or the global one when it sets none. Spans and uploads both use it.
func (s *Service) Expiry(project *tables.TableTraceProject, from time.Time) *time.Time {
	return s.spanExpiry(project, from)
}

// Barrier waits until every request queued before it is written. It queues an empty request:
// the committer writes batches one at a time in arrival order, so once the empty request is
// answered every earlier one has been written.
func (s *Service) Barrier(ctx context.Context) error {
	request := &commitRequest{result: make(chan error, 1)}
	if err := s.enqueue(ctx, request); err != nil {
		if !errors.Is(err, ErrClosed) {
			return err
		}
		// The service is closing: ErrClosed is returned once the committer has written every
		// request accepted before Close, so it too means that everything earlier is written.
		select {
		case <-s.exited:
			return ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	select {
	case err := <-request.result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// spanExpiry is when a span of the project stops being kept, nil for never.
func (s *Service) spanExpiry(project *tables.TableTraceProject, from time.Time) *time.Time {
	days := 0
	if project != nil && project.RetentionDays != nil {
		days = *project.RetentionDays
	} else if s.cfg.RetentionDays != nil {
		days = s.cfg.RetentionDays()
	}
	if days <= 0 {
		return nil
	}
	return new(from.AddDate(0, 0, days))
}

// commitLoop is the group commit: requests that arrive within one commit window share one write.
// With a zero CommitWindow, the default, a batch is written as soon as nothing more is queued: a
// lone request is written at once, and requests that arrive during a write share the next one. A
// non-zero window is meant only for a store that is slow per write.
func (s *Service) commitLoop() {
	defer s.wg.Done()
	defer close(s.exited)
	for {
		var batch []*commitRequest
		select {
		case request := <-s.requests:
			batch = append(batch, request)
		case <-s.done:
			s.drain()
			return
		}
		parts := len(batch[0].parts)
		// Take what is already queued. Requests that arrived while the last batch was being written
		// are waiting here, so batches grow with load by themselves and an idle service adds no wait.
	queued:
		for parts < s.cfg.MaxBatchParts {
			select {
			case request := <-s.requests:
				batch = append(batch, request)
				parts += len(request.parts)
			default:
				break queued
			}
		}
		if s.cfg.CommitWindow > 0 {
			timer := time.NewTimer(s.cfg.CommitWindow)
		collect:
			for parts < s.cfg.MaxBatchParts {
				select {
				case request := <-s.requests:
					batch = append(batch, request)
					parts += len(request.parts)
				case <-timer.C:
					break collect
				}
			}
			timer.Stop()
		}
		s.commit(batch)
	}
}

// drain writes whatever was queued when the service closed.
func (s *Service) drain() {
	for {
		select {
		case request := <-s.requests:
			s.commit([]*commitRequest{request})
		default:
			return
		}
	}
}

func (s *Service) commit(batch []*commitRequest) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := s.write(ctx, batch)
	if err != nil && s.logger != nil {
		s.logger.Error("traceingest: failed to commit %d requests: %v", len(batch), err)
	}
	for _, request := range batch {
		// A request with nothing to store, such as a barrier, wrote nothing that could fail.
		if len(request.parts) == 0 {
			request.result <- nil
			continue
		}
		request.result <- err
	}
}

type spanRef struct {
	projectID, traceID, spanID string
}

// write stores a batch: the parts first, then every span they touch, refolded.
func (s *Service) write(ctx context.Context, batch []*commitRequest) error {
	// Enrichment patches spans this commit may also write; see updateEnrichment.
	s.spanWriteMu.Lock()
	defer s.spanWriteMu.Unlock()
	var parts []*logstore.TraceSpanPart
	fresh := make(map[spanRef][]*SpanPart)
	meta := make(map[spanRef]*commitRequest)
	source := make(map[spanRef]string)
	// held maps a part id to the part this batch already holds decoded.
	held := make(map[string]*SpanPart)
	for _, request := range batch {
		parts = append(parts, request.parts...)
		for i, span := range request.spans {
			ref := spanRef{request.parts[i].ProjectID, span.TraceID, span.SpanID}
			held[span.ID] = span
			fresh[ref] = append(fresh[ref], span)
			meta[ref] = request
			if source[ref] == "" {
				source[ref] = request.parts[i].Source
			}
		}
	}
	// A batch of barriers only has to be answered.
	if len(parts) == 0 {
		return nil
	}
	inserted, err := s.store.BatchCreateTraceSpanParts(ctx, parts)
	if err != nil {
		return fmt.Errorf("failed to store span parts: %w", err)
	}
	// Some ids were stored already: a retried part. Its payload can differ from the one stored when
	// the id is keyed and the part hooks' output changed, and the store kept the first one.
	if inserted < len(parts) {
		if err := s.foldKeptPayloads(ctx, parts, held); err != nil {
			return err
		}
	}

	byTrace := make(map[logstore.TraceKey][]string)
	for ref := range fresh {
		key := logstore.TraceKey{ProjectID: ref.projectID, TraceID: ref.traceID}
		byTrace[key] = append(byTrace[key], ref.spanID)
	}
	var folded []*logstore.TraceSpan
	var scores []*logstore.TraceScore
	var comments []*logstore.TraceComment
	dirty := make([]logstore.TraceKey, 0, len(byTrace))
	for key, spanIDs := range byTrace {
		dirty = append(dirty, key)
		// The parts are read back so a part another request or node stored is folded in too. Only
		// their headers: a part this batch just wrote is already in memory, and decoding its JSON
		// again was a third of ingest allocation. Payloads are fetched for the other parts alone.
		headers, err := s.store.ListTraceSpanPartHeadersForSpans(ctx, key.ProjectID, key.TraceID, spanIDs)
		if err != nil {
			return fmt.Errorf("failed to load span parts: %w", err)
		}
		var missing []string
		for _, header := range headers {
			if held[header.ID] == nil {
				missing = append(missing, header.ID)
			}
		}
		earlier, err := s.store.FindTraceSpanParts(ctx, missing)
		if err != nil {
			return fmt.Errorf("failed to load span parts: %w", err)
		}
		decoded := make(map[string]*SpanPart, len(earlier))
		for _, stored := range earlier {
			// A part that no longer decodes is skipped, never a reason to fail the batch.
			if part, err := partFromStored(stored); err == nil {
				decoded[stored.ID] = part
			}
		}
		all := make(map[string][]*SpanPart, len(spanIDs))
		for _, header := range headers {
			part := held[header.ID]
			if part != nil {
				// The stored receive time is the first one when the same part was sent before.
				part.ReceivedAt = header.ReceivedAt
			} else if part = decoded[header.ID]; part == nil {
				continue
			}
			all[header.SpanID] = append(all[header.SpanID], part)
		}
		spanKeys := make([]logstore.TraceSpanKey, len(spanIDs))
		for i, id := range spanIDs {
			spanKeys[i] = logstore.TraceSpanKey{TraceID: key.TraceID, SpanID: id}
		}
		existing, err := s.store.FindTraceSpans(ctx, key.ProjectID, spanKeys)
		if err != nil {
			return fmt.Errorf("failed to load stored spans: %w", err)
		}
		storedSpans := make(map[string]*logstore.TraceSpan, len(existing))
		for _, span := range existing {
			storedSpans[span.SpanID] = span
		}
		for _, spanID := range spanIDs {
			ref := spanRef{key.ProjectID, key.TraceID, spanID}
			stored := storedSpans[spanID]
			inputs := all[spanID]
			hasBase := false
			for _, part := range inputs {
				hasBase = hasBase || !part.IsMerge
			}
			// Without the base among the stored parts, the stored span already holds the parts that
			// expired. The parts still stored, this batch's among them, are laid over it again in
			// receive order: laying a part twice changes nothing, and a retried part that was already
			// stored keeps its first receive time, so it cannot undo a newer part.
			if len(inputs) == 0 {
				inputs = fresh[ref]
			}
			part := Fold(stored, inputs)
			span := part.Span(key.ProjectID, source[ref], stored)
			request := meta[ref]
			if stored == nil {
				span.ExpiresAt = s.spanExpiry(request.project, time.Now().UTC())
			} else if stored.Source != "" {
				span.Source = stored.Source
			}
			span.ContentHidden = span.ContentHidden || request.hidden
			for _, hook := range s.hooks {
				hook(ctx, span)
			}
			folded = append(folded, span)
			for name, value := range part.Scores {
				scores = append(scores, &logstore.TraceScore{
					ID: rowID("score", key.ProjectID, key.TraceID, spanID, name), ProjectID: key.ProjectID, TraceID: key.TraceID, SpanID: spanID,
					Name: name, Value: new(value), DataType: "numeric", Source: logstore.TraceAuthorSDK, ExpiresAt: span.ExpiresAt,
				})
			}
			for _, text := range part.Comments {
				comments = append(comments, &logstore.TraceComment{
					ID: rowID("comment", key.ProjectID, key.TraceID, spanID, text), ProjectID: key.ProjectID, TraceID: key.TraceID, SpanID: spanID,
					Text: text, Source: logstore.TraceAuthorSDK, ExpiresAt: span.ExpiresAt,
				})
			}
		}
	}
	if err := s.store.UpsertTraceSpans(ctx, folded); err != nil {
		return fmt.Errorf("failed to store spans: %w", err)
	}
	if err := s.store.UpsertTraceScores(ctx, scores); err != nil {
		return fmt.Errorf("failed to store span scores: %w", err)
	}
	for _, comment := range comments {
		if err := s.store.CreateTraceComment(ctx, comment); err != nil {
			return fmt.Errorf("failed to store span comment: %w", err)
		}
	}
	if err := s.store.MarkTracesDirty(ctx, dirty); err != nil {
		return fmt.Errorf("failed to queue trace rollups: %w", err)
	}
	return nil
}

// foldKeptPayloads makes the fold use the payload the store kept for each keyed part of the batch, so
// the folded span matches what a later refold reads from the stored parts. A part whose id is its
// content hash has the stored payload already. A store that replaces on insert reports every part
// as new and kept the batch's payload, so this does not run for it.
func (s *Service) foldKeptPayloads(ctx context.Context, parts []*logstore.TraceSpanPart, held map[string]*SpanPart) error {
	sent := make(map[string]string)
	var ids []string
	for _, part := range parts {
		if part.ID != part.ContentID() {
			sent[part.ID] = part.Payload
			ids = append(ids, part.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	stored, err := s.store.FindTraceSpanParts(ctx, ids)
	if err != nil {
		return fmt.Errorf("failed to load stored span parts: %w", err)
	}
	for _, kept := range stored {
		part := held[kept.ID]
		if part == nil || kept.Payload == sent[kept.ID] {
			continue
		}
		decoded, err := partFromStored(kept)
		if err != nil {
			continue // a stored part that no longer decodes is left to the batch's own payload
		}
		// In place: the batch's span lists hold the same pointer.
		*part = *decoded
	}
	return nil
}

// cachedProject loads a project by id through the short project cache.
func (s *Service) cachedProject(ctx context.Context, id string) (*tables.TableTraceProject, error) {
	now := time.Now()
	s.mu.Lock()
	cached, ok := s.projects[id]
	gen := s.projectsGen
	s.mu.Unlock()
	if ok && now.Before(cached.expires) {
		return cached.project, nil
	}
	project, err := s.config.GetTraceProject(ctx, id)
	if err != nil {
		return nil, err
	}
	s.cacheProject(id, project, gen, now)
	return project, nil
}

// cacheProject stores a project read under key, unless InvalidateProjects ran since gen was taken.
func (s *Service) cacheProject(key string, project *tables.TableTraceProject, gen uint64, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.projectsGen != gen {
		return
	}
	s.projects[key] = cachedProject{project: project, expires: now.Add(projectCacheTTL)}
}

// rowID derives a stable id, so a score or comment sent again replaces its first copy.
func rowID(fields ...string) string {
	size := 0
	for _, field := range fields {
		size += len(field) + 4
	}
	// The hashed bytes are "<len>:<field>" for each field, in order. Stored ids depend on them.
	buf := make([]byte, 0, size)
	for _, field := range fields {
		buf = strconv.AppendInt(buf, int64(len(field)), 10)
		buf = append(buf, ':')
		buf = append(buf, field...)
	}
	sum := sha256.Sum256(buf)
	var encoded [sha256.Size * 2]byte
	hex.Encode(encoded[:], sum[:])
	return string(encoded[:40])
}

// rollupLoop rebuilds the rollup row of every trace marked dirty.
func (s *Service) rollupLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.RollupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := s.FlushRollups(ctx); err != nil && s.logger != nil {
				s.logger.Warn("traceingest: failed to rebuild trace rollups: %v", err)
			}
			cancel()
		case <-s.done:
			return
		}
	}
}

// FlushRollups links, prices and rolls up every trace waiting for it. A trace that fails stays
// queued and does not hold up the others: it goes to the back of the queue and is not listed again
// in this flush. The errors are returned together once every other trace has been processed.
func (s *Service) FlushRollups(ctx context.Context) error {
	if err := s.requeueDueRetries(ctx, time.Now()); err != nil {
		return err
	}
	var failed map[logstore.TraceKey]struct{}
	var errs []error
	for {
		dirty, err := s.store.ListDirtyTraces(ctx, 200)
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		progressed := false
		for _, trace := range dirty {
			if _, seen := failed[trace.TraceKey]; seen {
				continue
			}
			if err := s.flushTrace(ctx, trace); err != nil {
				if failed == nil {
					failed = make(map[logstore.TraceKey]struct{})
				}
				failed[trace.TraceKey] = struct{}{}
				errs = append(errs, err)
				s.requeueFailedTrace(ctx, trace.TraceKey)
				continue
			}
			progressed = true
		}
		// A listing of only traces that already failed in this flush means the rest are done.
		if len(dirty) < 200 || !progressed {
			return errors.Join(errs...)
		}
	}
}

// flushTrace links, prices and rolls up one trace and takes it off the queue.
func (s *Service) flushTrace(ctx context.Context, trace logstore.DirtyTrace) error {
	retry, err := s.enrichTrace(ctx, trace.TraceKey)
	if err != nil {
		return err
	}
	rolled, err := s.store.RecomputeTraceRollup(ctx, trace.ProjectID, trace.TraceID)
	if err != nil {
		return err
	}
	if err := s.store.ClearTraceDirty(ctx, trace); err != nil {
		return err
	}
	exportPending := s.traceRolledUp(ctx, rolled)
	s.scheduleRetry(trace.TraceKey, retry)
	if exportPending {
		// After scheduleRetry, which forgets a trace whose matching is done.
		s.scheduleExportRetry(trace.TraceKey)
	}
	return nil
}

// requeueFailedTrace moves a trace that failed to the back of the queue, so a run of failing traces
// cannot fill every listing, and drops its retry booking: the queued mark is what brings it back,
// and it survives a restart. If the move fails, the trace keeps the mark it had.
func (s *Service) requeueFailedTrace(ctx context.Context, key logstore.TraceKey) {
	s.mu.Lock()
	delete(s.retries, key)
	s.mu.Unlock()
	if err := s.store.MarkTracesDirty(ctx, []logstore.TraceKey{key}); err != nil && s.logger != nil {
		s.logger.Warn("traceingest: failed to requeue trace %s: %v", key.TraceID, err)
	}
}

// scheduleRetry books the next look at a trace, or forgets it once every call is linked or the
// retries are used up.
func (s *Service) scheduleRetry(key logstore.TraceKey, retry bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, scheduled := s.retries[key]
	now := time.Now()
	if !retry {
		// Every link is final. One last pass still comes, after the longest delay, to refresh the
		// snapshots: the gateway can fill in a cost after a row is final (a pricing recalculation).
		// After that pass the trace is forgotten. The entry is one small value per trace for at most
		// the longest delay.
		if scheduled && current.final {
			if !current.at.IsZero() {
				// The last pass has not fired yet (requeueDueRetries clears the time when it does): a
				// pass for a new part does not consume it, even one that ends after it was due.
				return
			}
			delete(s.retries, key)
			return
		}
		final := len(matchRetryDelays)
		s.retries[key] = matchRetry{attempt: final, at: now.Add(matchRetryDelays[final-1]), final: true}
		return
	}
	if scheduled && current.final {
		// A call that is not linked yet arrived while the last refresh was booked. It gets the
		// retry schedule from the start, never later than the refresh that was already due.
		at := now.Add(matchRetryDelays[0])
		if current.at.After(now) && current.at.Before(at) {
			at = current.at
		}
		s.retries[key] = matchRetry{attempt: 1, at: at}
		return
	}
	if scheduled && current.at.After(now) {
		return // already booked: a new part of the trace does not restart the schedule
	}
	if current.attempt >= len(matchRetryDelays) {
		delete(s.retries, key)
		return
	}
	s.retries[key] = matchRetry{attempt: current.attempt + 1, at: now.Add(matchRetryDelays[current.attempt])}
}

// requeueDueRetries marks the traces whose retry time has come.
func (s *Service) requeueDueRetries(ctx context.Context, now time.Time) error {
	var due []logstore.TraceKey
	s.mu.Lock()
	for key, retry := range s.retries {
		if !retry.at.After(now) {
			due = append(due, key)
			// The booked pass has fired: the pass it causes may settle the entry.
			retry.at = time.Time{}
			s.retries[key] = retry
		}
	}
	s.mu.Unlock()
	return s.store.MarkTracesDirty(ctx, due)
}
