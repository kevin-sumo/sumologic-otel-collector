// Copyright The OpenTelemetry Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//       http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package auditdaggregatorprocessor

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	libaudit "github.com/elastic/go-libaudit/v2"
	"github.com/elastic/go-libaudit/v2/auparse"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
	"go.uber.org/zap"
)

// Attribute keys this processor writes on emitted aggregated records. The
// `auditd.` prefix (not `audit.`) matches the Linux subsystem name and
// lines up with the processor's own type identifier (`auditd_aggregator`).
const (
	outAttrSerial  = "auditd.serial"
	outAttrSuccess = "auditd.success"
	outAttrKey     = "auditd.key"
	outAttrTags    = "auditd.tags"
)

// Body key under which the ordered per-record slice is emitted. Placed in
// Body (not Attributes) because OTLP consumers typically preserve Body's
// structure verbatim while routing Attributes through an internal searchable
// map (where key order may not be honored).
const outBodyKeyRecords = "auditd.records"

// eventNamePrefix is prepended to the lowercase primary record type to form
// the OTel LogRecord EventName — e.g. `auditd.syscall`, `auditd.user_login`.
const eventNamePrefix = "auditd."

// promotedField declares one entry in the set of top-level `auditd.*`
// attributes derived from the primary record. `kind` controls the emitted
// pdata type: `kindStr` → string, `kindInt` → int64 when the value parses
// as an integer (otherwise string fallback).
type promotedField struct {
	from string
	to   string
	kind promotedKind
}

type promotedKind uint8

const (
	kindStr promotedKind = iota
	kindInt
)

// promotableFields is the fixed set of top-level attributes lifted from the
// primary record. Order here controls the on-wire attribute order.
//
// Note: `uid` / `auid` are intentionally string even though they parse as
// integers — audit IDs can be remapped to names by auparse when a
// `subj_user`-style lookup resolves them, and callers that query these
// fields usually compare against user strings.
var promotableFields = []promotedField{
	{"syscall", "auditd.syscall", kindStr},
	{"pid", "auditd.pid", kindInt},
	{"ppid", "auditd.ppid", kindInt},
	{"comm", "auditd.comm", kindStr},
	{"exe", "auditd.exe", kindStr},
	{"uid", "auditd.uid", kindStr},
	{"auid", "auditd.auid", kindStr},
}

// dedupFromPrimary enumerates raw kv keys to suppress from the primary
// record's auditd.records[i] entry because they are identically represented
// in the top-level auditd.* attributes (same value, same type). Keys where
// the top-level carries a different form stay in the record entry — e.g.:
//
//   - `syscall`: top-level is the enriched name ("execve"), record keeps
//     the raw number (59), so both are kept.
//   - `result`: not promoted at all; the record keeps the raw "yes"/"no"
//     string (as `success`), while top-level has `auditd.success` bool
//     derived from the normalized `result`.
//   - `arch` / `exit`: not promoted at all; the record is the only place
//     these surface.
var dedupFromPrimary = map[string]struct{}{
	"pid":  {},
	"ppid": {},
	"comm": {},
	"exe":  {},
	"uid":  {},
	"auid": {},
}

// recordIntKeys is the set of per-record kv keys emitted as int64 inside
// auditd.records[i]. Everything else stays string — including IDs that could
// parse numerically but whose canonical representation matters (inode, mode,
// hex arch values, addresses like a0..a9).
var recordIntKeys = map[string]struct{}{
	"syscall": {}, // the raw syscall number (name is at top-level)
	"exit":    {},
	"argc":    {},
	"item":    {},
	"items":   {},
}

// auditdAggregatorProcessor implements processor.Logs directly. Serial-keyed
// reassembly (including EOE detection, time-based eviction, sequence
// wraparound, and lost-event tracking) is delegated to go-libaudit's
// Reassembler; this processor turns each incoming plog.LogRecord into an
// *auparse.AuditMessage and each completed group back into a structured
// plog.Logs for the next consumer.
//
// EOE records are consumed by the Reassembler as a terminator and do not
// appear in the emitted group — matching auditd semantics and how Elastic
// Auditbeat emits events.
//
// The processor also implements libaudit.Stream — ReassemblyComplete and
// EventsLost are invoked synchronously from PushMessage / Maintain / Close.
type auditdAggregatorProcessor struct {
	cfg    *Config
	logger *zap.Logger
	next   consumer.Logs

	// now is the clock used for lastActivity bookkeeping. Injectable so
	// tests can advance time deterministically; defaults to time.Now.
	now func() time.Time

	// hostsMu guards hosts. One Reassembler per originating host keeps
	// same-serial-different-host events from colliding in the state
	// machine (critical when the upstream receiver is forwarding syslog
	// from many hosts to a central collector).
	hostsMu sync.Mutex
	hosts   map[string]*hostReassembler

	ctxMu sync.Mutex
	ctxs  map[eventKey]*eventContext

	doneOnce sync.Once
	done     chan struct{}
	wg       sync.WaitGroup
	closed   atomic.Bool
}

// hostReassembler bundles a per-host Reassembler with its Stream wrapper so
// ReassemblyComplete callbacks carry back the host they fired for.
// lastActivity is written under auditdAggregatorProcessor.hostsMu by
// reassemblerFor; evictIdleHosts reads it under the same lock to bound
// the race between push and eviction.
type hostReassembler struct {
	host         string
	rea          *libaudit.Reassembler
	stream       *perHostStream
	lastActivity time.Time
}

// perHostStream implements libaudit.Stream for one host. It delegates both
// callbacks to the processor, tagging them with its host so the processor
// can look up the correct eventContext and label EventsLost logs correctly.
type perHostStream struct {
	p    *auditdAggregatorProcessor
	host string
}

func (s *perHostStream) ReassemblyComplete(msgs []*auparse.AuditMessage) {
	s.p.onReassemblyComplete(s.host, msgs)
}

func (s *perHostStream) EventsLost(count int) {
	s.p.logger.Warn("auditd events lost",
		zap.String("host.name", s.host), zap.Int("count", count))
}

// eventKey combines originating host with auditd sequence. Needed because
// sequence numbers are kernel-local — two hosts can both emit `audit(TS:42)`
// and we must not merge them.
type eventKey struct {
	host string
	seq  uint32
}

type eventContext struct {
	// host is the identity hostFromRecord returned when the first record
	// in this group arrived. Carried on the context so emit can restore it
	// as `host.name` on the output resource — important when hostname
	// came from a log attribute (filelog operator, syslog receiver) that
	// isn't propagated when we rebuild the record.
	host string

	serial        string
	ts            pcommon.Timestamp
	obsTs         pcommon.Timestamp
	resourceAttrs pcommon.Map
	scopeName     string
	scopeVersion  string
}

func newAuditdAggregatorProcessor(
	params processor.Settings,
	cfg *Config,
	next consumer.Logs,
) *auditdAggregatorProcessor {
	return &auditdAggregatorProcessor{
		cfg:    cfg,
		logger: params.Logger,
		next:   next,
		now:    time.Now,
		hosts:  make(map[string]*hostReassembler),
		ctxs:   make(map[eventKey]*eventContext),
		done:   make(chan struct{}),
	}
}

// reassemblerFor returns the Reassembler responsible for the given host,
// lazily creating one on first sight. Each host gets its own MaxInFlight /
// Timeout budget — a noisy host can't crowd out other hosts' reassembly.
//
// lastActivity is bumped on every call under hostsMu. evictIdleHosts
// reads it under the same lock, so any host actively being pushed-to
// can't be seen as idle — the race between reassemblerFor returning and
// the subsequent PushMessage is covered.
func (p *auditdAggregatorProcessor) reassemblerFor(host string) *hostReassembler {
	p.hostsMu.Lock()
	defer p.hostsMu.Unlock()
	if hr, ok := p.hosts[host]; ok {
		hr.lastActivity = p.now()
		return hr
	}
	stream := &perHostStream{p: p, host: host}
	rea, err := libaudit.NewReassembler(p.cfg.MaxInFlight, p.cfg.Timeout, stream)
	if err != nil {
		// Validate() guarantees positive MaxInFlight / Timeout. The only way
		// NewReassembler errors is a nil stream — not possible here. Panic
		// surfaces a programmer error rather than silently dropping the host.
		panic("auditdaggregatorprocessor: NewReassembler failed: " + err.Error())
	}
	hr := &hostReassembler{host: host, rea: rea, stream: stream, lastActivity: p.now()}
	p.hosts[host] = hr
	return hr
}

// evictIdleHosts removes host entries whose lastActivity is older than
// HostIdleTimeout. Collection is done under hostsMu; the Close() calls run
// outside the lock so a potentially-slow drain callback can't stall other
// hosts' ingestion. When HostIdleTimeout is 0, eviction is disabled.
//
// Close() on each evicted Reassembler drains any still-buffered events
// through the normal perHostStream.ReassemblyComplete callback, so
// no data is lost on eviction.
func (p *auditdAggregatorProcessor) evictIdleHosts() {
	if p.cfg.HostIdleTimeout <= 0 {
		return
	}
	threshold := p.now().Add(-p.cfg.HostIdleTimeout)

	p.hostsMu.Lock()
	var evicted []*hostReassembler
	for h, hr := range p.hosts {
		if hr.lastActivity.Before(threshold) {
			evicted = append(evicted, hr)
			delete(p.hosts, h)
		}
	}
	p.hostsMu.Unlock()

	for _, hr := range evicted {
		if err := hr.rea.Close(); err != nil {
			p.logger.Debug("reassembler Close returned error during idle eviction",
				zap.String("host.name", hr.host), zap.Error(err))
		} else {
			p.logger.Debug("evicted idle host reassembler",
				zap.String("host.name", hr.host))
		}
	}
}

func (p *auditdAggregatorProcessor) Capabilities() consumer.Capabilities {
	return consumer.Capabilities{MutatesData: false}
}

func (p *auditdAggregatorProcessor) Start(_ context.Context, _ component.Host) error {
	p.wg.Add(1)
	go p.maintain()
	return nil
}

func (p *auditdAggregatorProcessor) Shutdown(_ context.Context) error {
	p.doneOnce.Do(func() { close(p.done) })
	p.wg.Wait()
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	// Close each host's Reassembler. Close drains remaining events; its
	// callbacks run on this goroutine and will flow through emit → next.
	p.hostsMu.Lock()
	hosts := make([]*hostReassembler, 0, len(p.hosts))
	for _, hr := range p.hosts {
		hosts = append(hosts, hr)
	}
	p.hostsMu.Unlock()
	for _, hr := range hosts {
		if err := hr.rea.Close(); err != nil {
			p.logger.Debug("reassembler Close returned error",
				zap.String("host.name", hr.host), zap.Error(err))
		}
	}
	return nil
}

func (p *auditdAggregatorProcessor) ConsumeLogs(ctx context.Context, logs plog.Logs) error {
	passthrough := plog.NewLogs()

	rls := logs.ResourceLogs()
	for i := 0; i < rls.Len(); i++ {
		rl := rls.At(i)
		sls := rl.ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			sl := sls.At(j)
			lrs := sl.LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				lr := lrs.At(k)
				msg, err := auparse.ParseLogLine(lr.Body().AsString())
				if err != nil || msg == nil {
					appendPassthrough(passthrough, rl, sl, lr)
					continue
				}
				host := hostFromRecord(rl, lr)
				p.registerContext(host, msg.Sequence, lr, rl, sl)
				// PushMessage may fire ReassemblyComplete / EventsLost on
				// this goroutine; no processor locks are held across it.
				p.reassemblerFor(host).rea.PushMessage(msg)
			}
		}
	}

	if passthrough.LogRecordCount() == 0 {
		return nil
	}
	return p.next.ConsumeLogs(ctx, passthrough)
}

func (p *auditdAggregatorProcessor) registerContext(
	host string,
	seq uint32,
	lr plog.LogRecord,
	rl plog.ResourceLogs,
	sl plog.ScopeLogs,
) {
	key := eventKey{host: host, seq: seq}
	p.ctxMu.Lock()
	defer p.ctxMu.Unlock()
	if _, ok := p.ctxs[key]; ok {
		return
	}
	p.ctxs[key] = &eventContext{
		host:          host,
		serial:        strconv.FormatUint(uint64(seq), 10),
		ts:            lr.Timestamp(),
		obsTs:         lr.ObservedTimestamp(),
		resourceAttrs: copyMap(rl.Resource().Attributes()),
		scopeName:     sl.Scope().Name(),
		scopeVersion:  sl.Scope().Version(),
	}
}

func (p *auditdAggregatorProcessor) popContext(key eventKey) *eventContext {
	p.ctxMu.Lock()
	defer p.ctxMu.Unlock()
	ctx := p.ctxs[key]
	delete(p.ctxs, key)
	return ctx
}

// onReassemblyComplete receives a completed group from one of the per-host
// Reassemblers (via perHostStream). The `host` parameter identifies which
// bucket fired so we can look up the correct eventContext.
func (p *auditdAggregatorProcessor) onReassemblyComplete(host string, msgs []*auparse.AuditMessage) {
	if len(msgs) == 0 {
		return
	}
	seq := msgs[0].Sequence
	evtCtx := p.popContext(eventKey{host: host, seq: seq})
	if evtCtx == nil {
		evtCtx = &eventContext{
			host:          host,
			serial:        strconv.FormatUint(uint64(seq), 10),
			resourceAttrs: pcommon.NewMap(),
		}
	}
	if err := p.emit(evtCtx, msgs); err != nil {
		p.logger.Warn("failed to forward aggregated auditd event",
			zap.String("host.name", host),
			zap.String("auditd.serial", evtCtx.serial), zap.Error(err))
	}
}

func (p *auditdAggregatorProcessor) maintain() {
	defer p.wg.Done()
	ticker := time.NewTicker(p.cfg.MaintenanceInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.done:
			return
		case <-ticker.C:
			if p.closed.Load() {
				return
			}
			// Drive Maintain on every known host. Each call may fire
			// callbacks synchronously for any event that aged out.
			p.hostsMu.Lock()
			hosts := make([]*hostReassembler, 0, len(p.hosts))
			for _, hr := range p.hosts {
				hosts = append(hosts, hr)
			}
			p.hostsMu.Unlock()
			for _, hr := range hosts {
				_ = hr.rea.Maintain()
			}
			// Evict host entries whose lastActivity passed the idle
			// threshold. Cheap sweep (O(hosts) under short lock hold).
			p.evictIdleHosts()
		}
	}
}

// emit builds and forwards a single aggregated plog.Logs from a completed
// group of AuditMessages. The emitted shape matches the target schema in
// the Approach Analysis wiki:
//
//   - LogRecord.EventName = "auditd.<primary_record_type>"
//   - LogRecord.SeverityText = "INFO", SeverityNumber = 9
//   - Attributes: a small fixed set of normalized auditd.* fields
//     (serial as int, pid/ppid as int, uid/auid as string, syscall name as
//     string, success as bool from auparse's normalized result).
//   - Body: {"auditd.records": [ {type, raw-kv-pairs, [message]}, ... ]}
//     Record entries carry RAW (pre-enrichment) kv values from the kernel
//     line — e.g. syscall=59 (int), arch="c000003e" (string hex).
func (p *auditdAggregatorProcessor) emit(evtCtx *eventContext, msgs []*auparse.AuditMessage) error {
	out := plog.NewLogs()
	rl := out.ResourceLogs().AppendEmpty()
	evtCtx.resourceAttrs.CopyTo(rl.Resource().Attributes())
	// Surface the bucketed host identity as `host.name` on the output
	// resource (OTel semantic convention). When the identity was derived
	// from a log attribute like syslogreceiver's `hostname`, this is the
	// only reliable way to preserve "which machine emitted this" through
	// the rebuild. Pre-existing host.name wins — this only fills gaps.
	if evtCtx.host != "" {
		if _, present := rl.Resource().Attributes().Get("host.name"); !present {
			rl.Resource().Attributes().PutStr("host.name", evtCtx.host)
		}
	}
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName(evtCtx.scopeName)
	sl.Scope().SetVersion(evtCtx.scopeVersion)
	lr := sl.LogRecords().AppendEmpty()
	lr.SetObservedTimestamp(evtCtx.obsTs)

	primary := primaryMessage(msgs)

	// LogRecord.Timestamp from the kernel's msg=audit(TS:SEQ) header via the
	// primary record. The input log record's Timestamp is typically unset
	// when the upstream receiver is filelogreceiver.
	switch {
	case primary != nil && !primary.Timestamp.IsZero():
		lr.SetTimestamp(pcommon.NewTimestampFromTime(primary.Timestamp))
	default:
		lr.SetTimestamp(evtCtx.ts)
	}

	// Standard OTel LogRecord fields. SeverityNumber 9 = INFO per
	// https://opentelemetry.io/docs/specs/otel/logs/data-model/#field-severitynumber
	lr.SetSeverityText("INFO")
	lr.SetSeverityNumber(plog.SeverityNumberInfo)
	if primary != nil {
		lr.SetEventName(eventNamePrefix + strings.ToLower(primary.RecordType.String()))
	}

	// Attributes. Order is deterministic because we insert in a fixed sequence.
	// auditd.serial is an int (parses from the sequence uint32).
	if seq, err := strconv.ParseInt(evtCtx.serial, 10, 64); err == nil {
		lr.Attributes().PutInt(outAttrSerial, seq)
	} else {
		lr.Attributes().PutStr(outAttrSerial, evtCtx.serial)
	}
	promoteFromPrimary(lr.Attributes(), primary)

	// Body: auditd.records slice.
	body := lr.Body().SetEmptyMap()
	records := body.PutEmptySlice(outBodyKeyRecords)
	for _, m := range msgs {
		p.appendRecordEntry(records.AppendEmpty().SetEmptyMap(), m, m == primary)
	}

	return p.next.ConsumeLogs(context.Background(), out)
}

// appendRecordEntry populates one auditd.records[i] entry with raw kv values
// from the kernel line. Keys appear in original left-to-right order with
// `type` forced first and `message` forced last (when include_raw_messages
// is on). The primary record drops any key that was promoted to a top-level
// auditd.* attribute to avoid duplicating the same data.
func (p *auditdAggregatorProcessor) appendRecordEntry(entry pcommon.Map, m *auparse.AuditMessage, isPrimary bool) {
	entry.PutStr("type", m.RecordType.String())

	var dedup map[string]struct{}
	if isPrimary {
		dedup = dedupFromPrimary
	}

	seen := map[string]struct{}{"type": {}}
	for _, kv := range parseRawKVs(m.RawData) {
		if _, skip := dedup[kv.key]; skip {
			continue
		}
		if _, dup := seen[kv.key]; dup {
			continue
		}
		seen[kv.key] = struct{}{}
		putTyped(entry, kv.key, kv.value)
	}

	if p.cfg.IncludeRawMessages {
		entry.PutStr("message", reconstructRawLine(m))
	}
}

// putTyped writes a kv pair onto a pcommon.Map, choosing int64 for keys in
// recordIntKeys when the value parses, string otherwise.
func putTyped(m pcommon.Map, key, value string) {
	if _, isInt := recordIntKeys[key]; isInt {
		if i, err := strconv.ParseInt(value, 10, 64); err == nil {
			m.PutInt(key, i)
			return
		}
	}
	m.PutStr(key, value)
}

// rawKV is a key=value pair extracted from an auditd record payload, in the
// order it appeared on the line.
type rawKV struct {
	key   string
	value string
}

// kvPairRegex captures one key=value pair:
//
//	group 1: key (\w+)
//	group 2: value inside double quotes (may contain spaces)
//	group 3: value inside single quotes (may contain spaces, often used for
//	         auditd's nested user-message blob)
//	group 4: bare value run (no whitespace)
//
// Values are emitted as whichever group matched.
var kvPairRegex = regexp.MustCompile(`(\w+)=(?:"([^"]*)"|'([^']*)'|(\S+))`)

// parseRawKVs extracts ordered kv pairs from an auditd record's payload.
// Strips the "audit(TS:SEQ): " header prefix that auparse leaves on RawData.
func parseRawKVs(raw string) []rawKV {
	if idx := strings.Index(raw, "): "); idx >= 0 {
		raw = raw[idx+3:]
	}
	matches := kvPairRegex.FindAllStringSubmatch(raw, -1)
	out := make([]rawKV, 0, len(matches))
	for _, m := range matches {
		var v string
		switch {
		case m[2] != "":
			v = m[2]
		case m[3] != "":
			v = m[3]
		default:
			v = m[4]
		}
		out = append(out, rawKV{key: m[1], value: v})
	}
	return out
}

// reconstructRawLine rebuilds the full "type=X msg=audit(TS:SEQ): ..." line
// originally emitted by the kernel. auparse strips the `type=X msg=` prefix
// from RawData; we reinstate it from the RecordType.
func reconstructRawLine(m *auparse.AuditMessage) string {
	return "type=" + m.RecordType.String() + " msg=" + m.RawData
}

// promoteFromPrimary writes the fixed set of auditd.* attributes from the
// primary record to the aggregated log record's attributes. `auditd.success`
// is a bool derived from auparse's normalized `result` field; `auditd.key`
// comes from msg.Tags() (auditd rule keys live outside Data()).
func promoteFromPrimary(attrs pcommon.Map, primary *auparse.AuditMessage) {
	if primary == nil {
		return
	}
	fields, _ := primary.Data()

	for _, f := range promotableFields {
		v, ok := fields[f.from]
		if !ok || v == "" {
			continue
		}
		switch f.kind {
		case kindInt:
			if i, err := strconv.ParseInt(v, 10, 64); err == nil {
				attrs.PutInt(f.to, i)
				continue
			}
			attrs.PutStr(f.to, v)
		default:
			attrs.PutStr(f.to, v)
		}
	}

	// auditd.success: bool derived from auparse's normalized result. result
	// is "success" or "fail"; map to the bool. Omit entirely when the primary
	// record has no result field (e.g. non-syscall records like PROCTITLE).
	if r, ok := fields["result"]; ok && r != "" {
		attrs.PutBool(outAttrSuccess, r == "success")
	}

	// Audit rule keys surface through Tags() rather than Data(). Promote the
	// first tag as auditd.key — the common single-key case; multiple tags go
	// under auditd.tags as a string slice.
	if tags, err := primary.Tags(); err == nil && len(tags) > 0 {
		attrs.PutStr(outAttrKey, tags[0])
		if len(tags) > 1 {
			slice := attrs.PutEmptySlice(outAttrTags)
			for _, t := range tags {
				slice.AppendEmpty().SetStr(t)
			}
		}
	}
}

// primaryMessage returns the SYSCALL record in the group, or the first record
// when there is no SYSCALL. Groups without a SYSCALL (daemon events,
// standalone PROCTITLE, login records) still get their EventName / attributes
// from whatever record started them.
func primaryMessage(msgs []*auparse.AuditMessage) *auparse.AuditMessage {
	for _, m := range msgs {
		if m.RecordType == auparse.AUDIT_SYSCALL {
			return m
		}
	}
	if len(msgs) > 0 {
		return msgs[0]
	}
	return nil
}

// hostFromRecord returns an identifier for the host that emitted an audit
// record. In priority order:
//
//  1. Resource attribute `host.name` — OTel semantic convention; set by any
//     well-behaved host-aware receiver or by a resource processor.
//  2. Resource attribute `host.id` — fallback when host.name isn't set but
//     an opaque host identifier is.
//  3. Log attribute `hostname` — what the syslog receiver typically sets
//     when parsing RFC 3164 / 5424 payloads.
//
// Returns the empty string when nothing identifies the host; records with
// no host identity share one Reassembler bucket, which is the right behavior
// for single-host (filelog tailing /var/log/audit/audit.log) deployments.
func hostFromRecord(rl plog.ResourceLogs, lr plog.LogRecord) string {
	if v, ok := rl.Resource().Attributes().Get("host.name"); ok {
		if s := v.AsString(); s != "" {
			return s
		}
	}
	if v, ok := rl.Resource().Attributes().Get("host.id"); ok {
		if s := v.AsString(); s != "" {
			return s
		}
	}
	if v, ok := lr.Attributes().Get("hostname"); ok {
		if s := v.AsString(); s != "" {
			return s
		}
	}
	return ""
}

func copyMap(src pcommon.Map) pcommon.Map {
	dst := pcommon.NewMap()
	src.CopyTo(dst)
	return dst
}

func appendPassthrough(dst plog.Logs, srcRL plog.ResourceLogs, srcSL plog.ScopeLogs, srcLR plog.LogRecord) {
	rl := dst.ResourceLogs().AppendEmpty()
	srcRL.Resource().CopyTo(rl.Resource())
	sl := rl.ScopeLogs().AppendEmpty()
	srcSL.Scope().CopyTo(sl.Scope())
	srcLR.CopyTo(sl.LogRecords().AppendEmpty())
}
