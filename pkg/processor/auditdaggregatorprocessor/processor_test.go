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
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
)

// execvePayload is a realistic SYSCALL=execve payload (the kv portion after
// `audit(TS:SEQ):`). Reused across tests that need a valid SYSCALL record
// but don't care about the exact pid/comm — keeps the test file from
// repeating ~15 lines of boilerplate per case.
const execvePayload = `arch=c000003e syscall=59 success=yes exit=0 ` +
	`ppid=1000 pid=4257 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 ` +
	`egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="ls" exe="/usr/bin/ls"`

func newTestProcessor(t *testing.T, cfg *Config, sink *consumertest.LogsSink) *auditdAggregatorProcessor {
	t.Helper()
	return newAuditdAggregatorProcessor(processor.Settings{
		ID:                component.NewIDWithName(Type, ""),
		TelemetrySettings: componenttest.NewNopTelemetrySettings(),
	}, cfg, sink)
}

// newTestPipeline wires a processor + sink in one call. All tests go through
// this so there's one place to adjust the setup if it grows.
func newTestPipeline(t *testing.T, cfg *Config) (*auditdAggregatorProcessor, *consumertest.LogsSink) {
	t.Helper()
	sink := new(consumertest.LogsSink)
	return newTestProcessor(t, cfg, sink), sink
}

func defaultTestCfg() *Config {
	return &Config{
		Timeout:             2 * time.Second,
		MaxInFlight:         1000,
		MaintenanceInterval: 500 * time.Millisecond,
	}
}

// fakeClock is a settable time source for deterministic eviction tests.
// Call now() via the auditdAggregatorProcessor.now field; call advance()
// between phases of the test.
type fakeClock struct{ t time.Time }

func newFakeClock() *fakeClock               { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }
func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// auditLine builds one `type=X msg=audit(TS:SEQ): PAYLOAD` line.
func auditLine(auditType, serial, payload string) string {
	return fmt.Sprintf("type=%s msg=audit(1715000000.123:%s): %s", auditType, serial, payload)
}

// auditLogs builds a plog.Logs with the given lines in one ResourceLogs /
// ScopeLogs. No host identity set.
func auditLogs(lines ...string) plog.Logs {
	return buildLogs("", "", lines)
}

// auditLogsWithHost tags the ResourceLogs with host.name = host. Simulates a
// host-aware receiver or a resourcedetection-processed upstream.
func auditLogsWithHost(host string, lines ...string) plog.Logs {
	return buildLogs(host, "", lines)
}

// auditLogsWithHostAttr sets hostname on each LogRecord's attributes.
// Simulates the syslog receiver's or filelog operator's output.
func auditLogsWithHostAttr(hostname string, lines ...string) plog.Logs {
	return buildLogs("", hostname, lines)
}

func buildLogs(resourceHost, logAttrHost string, lines []string) plog.Logs {
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	if resourceHost != "" {
		rl.Resource().Attributes().PutStr("host.name", resourceHost)
	}
	sl := rl.ScopeLogs().AppendEmpty()
	for _, line := range lines {
		lr := sl.LogRecords().AppendEmpty()
		lr.Body().SetStr(line)
		if logAttrHost != "" {
			lr.Attributes().PutStr("hostname", logAttrHost)
		}
	}
	return logs
}

// synthLogs builds a single-record plog.Logs with the given body string and
// no attributes — used only for the non-audit passthrough test.
func synthLogs(body string) plog.Logs {
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	sl := rl.ScopeLogs().AppendEmpty()
	sl.LogRecords().AppendEmpty().Body().SetStr(body)
	return logs
}

func TestProcessorCapabilities(t *testing.T) {
	p, _ := newTestPipeline(t, defaultTestCfg())
	assert.False(t, p.Capabilities().MutatesData)
}

func TestConsumeLogs_PassthroughWhenUnparseable(t *testing.T) {
	p, sink := newTestPipeline(t, defaultTestCfg())
	require.NoError(t, p.ConsumeLogs(context.Background(), synthLogs("unrelated non-audit line")))

	require.Equal(t, 1, sink.LogRecordCount())
	got := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	assert.Equal(t, "unrelated non-audit line", got.Body().AsString())
}

func TestConsumeLogs_AggregatesOnEOE(t *testing.T) {
	p, sink := newTestPipeline(t, defaultTestCfg())

	// Spread one event across three ConsumeLogs calls — proves the
	// Reassembler's state survives across them.
	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		auditLine("SYSCALL", "4821", execvePayload),
		auditLine("EXECVE", "4821", `argc=3 a0="/bin/bash" a1="-c" a2="ls -la"`),
	)))
	assert.Equal(t, 0, sink.LogRecordCount(), "no emission before EOE")

	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		auditLine("CWD", "4821", `cwd="/root"`),
		auditLine("PATH", "4821", `item=0 name="/bin/bash"`),
	)))
	assert.Equal(t, 0, sink.LogRecordCount(), "still no emission before EOE")

	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		auditLine("EOE", "4821", ""),
	)))

	// EOE is a terminator and is NOT in the emitted group — matches
	// auditd / Auditbeat semantics.
	require.Equal(t, 1, sink.LogRecordCount())
	assertAggregatedShape(t, sink.AllLogs()[0], 4821, []string{"SYSCALL", "EXECVE", "CWD", "PATH"})
}

func TestConsumeLogs_InterleavedSerials(t *testing.T) {
	p, sink := newTestPipeline(t, defaultTestCfg())

	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		auditLine("SYSCALL", "100", execvePayload),
		auditLine("SYSCALL", "200", execvePayload),
		auditLine("EXECVE", "100", `argc=1 a0="/bin/a"`),
		auditLine("EOE", "200", ""),
		auditLine("EOE", "100", ""),
	)))

	require.Equal(t, 2, sink.LogRecordCount())
	assert.ElementsMatch(t, []int64{100, 200}, collectSerials(sink))
}

func TestConsumeLogs_MaxInFlightEviction(t *testing.T) {
	// MaxInFlight=2 + 3 distinct serials without EOE → lowest-sequence
	// group gets evicted by the Reassembler.
	p, sink := newTestPipeline(t, &Config{
		Timeout:             time.Minute,
		MaxInFlight:         2,
		MaintenanceInterval: 10 * time.Millisecond,
	})

	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		auditLine("SYSCALL", "100", execvePayload),
		auditLine("SYSCALL", "200", execvePayload),
		auditLine("SYSCALL", "300", execvePayload),
	)))

	require.Equal(t, 1, sink.LogRecordCount(), "lowest-sequence group should have been evicted")
	assert.Equal(t, int64(100), serialOf(sink.AllLogs()[0]))
}

func TestShutdownDrainsPending(t *testing.T) {
	p, sink := newTestPipeline(t, defaultTestCfg())
	require.NoError(t, p.Start(context.Background(), componenttest.NewNopHost()))

	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		auditLine("SYSCALL", "777", execvePayload),
	)))
	assert.Equal(t, 0, sink.LogRecordCount())

	require.NoError(t, p.Shutdown(context.Background()))
	require.Equal(t, 1, sink.LogRecordCount(), "shutdown must drain buffered groups via reassembler.Close")
	assert.Equal(t, int64(777), serialOf(sink.AllLogs()[0]))
}

func TestShutdownIsIdempotent(t *testing.T) {
	p, _ := newTestPipeline(t, defaultTestCfg())
	require.NoError(t, p.Start(context.Background(), componenttest.NewNopHost()))
	require.NoError(t, p.Shutdown(context.Background()))
	require.NoError(t, p.Shutdown(context.Background())) // must not deadlock or double-close
}

func TestConsumeLogs_TargetSchema(t *testing.T) {
	// Pins the exact schema from the Approach Analysis wiki:
	//   * EventName = auditd.<primary_record_type_lowercase>
	//   * SeverityText = INFO, SeverityNumber = 9
	//   * Top-level auditd.* attributes with correct types
	//   * Body = {"auditd.records": [ {type, raw kv pairs, ...}, ... ]}
	//     with raw (pre-enrichment) values and int typing on known numeric keys
	p, sink := newTestPipeline(t, defaultTestCfg())

	// Use the full payload with items/a0..a3/key since this test checks all of them.
	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		auditLine("SYSCALL", "50406",
			`arch=c000003e syscall=59 success=yes exit=0 a0=7ffd a1=7ffe a2=7fff a3=0 `+
				`items=2 ppid=4256 pid=4257 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 `+
				`egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="ls" exe="/usr/bin/ls" `+
				`key="file-access"`),
		auditLine("EXECVE", "50406", `argc=3 a0="/bin/bash" a1="-c" a2="ls -la"`),
		auditLine("EOE", "50406", ""),
	)))

	require.Equal(t, 1, sink.LogRecordCount())
	lr := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)

	assert.Equal(t, "auditd.syscall", lr.EventName())
	assert.Equal(t, "INFO", lr.SeverityText())
	assert.Equal(t, plog.SeverityNumberInfo, lr.SeverityNumber())

	assertIntAttr(t, lr, "auditd.serial", 50406)
	assertStrAttr(t, lr, "auditd.syscall", "execve") // enriched name
	assertIntAttr(t, lr, "auditd.pid", 4257)
	assertIntAttr(t, lr, "auditd.ppid", 4256)
	assertStrAttr(t, lr, "auditd.uid", "0")
	assertStrAttr(t, lr, "auditd.auid", "1000")
	assertStrAttr(t, lr, "auditd.comm", "ls")
	assertStrAttr(t, lr, "auditd.exe", "/usr/bin/ls")
	assertStrAttr(t, lr, "auditd.key", "file-access")
	assertBoolAttr(t, lr, "auditd.success", true)

	// Pre-rename regression guard — old prefix / removed-entirely keys.
	for _, dropped := range []string{"audit.serial", "audit.records", "audit.record_count", "event.kind"} {
		_, ok := lr.Attributes().Get(dropped)
		assert.False(t, ok, "pre-rename key %q should not reappear", dropped)
	}
	// Pruned auditd.* keys: moved to records-only, never surface at top-level.
	for _, dropped := range []string{"auditd.result", "auditd.exit", "auditd.arch", "auditd.tty", "auditd.ses", "auditd.euid", "auditd.gid", "auditd.egid"} {
		_, ok := lr.Attributes().Get(dropped)
		assert.False(t, ok, "pruned attribute %q should not be present", dropped)
	}

	records, ok := lr.Body().Map().Get(outBodyKeyRecords)
	require.True(t, ok, "missing %s under Body", outBodyKeyRecords)
	require.Equal(t, pcommon.ValueTypeSlice, records.Type())
	slice := records.Slice()
	require.Equal(t, 2, slice.Len(), "EOE is terminator-only")

	// SYSCALL entry carries RAW (not enriched) values.
	syscall := slice.At(0).Map()
	assertStrEntry(t, syscall, "type", "SYSCALL")
	assertStrEntry(t, syscall, "arch", "c000003e") // raw hex, not "x86_64"
	assertIntEntry(t, syscall, "syscall", 59)      // raw number, not "execve"
	assertStrEntry(t, syscall, "success", "yes")   // raw, not normalized "success"
	assertIntEntry(t, syscall, "exit", 0)
	for _, p := range []string{"pid", "ppid", "comm", "exe", "uid", "auid", "result"} {
		_, ok := syscall.Get(p)
		assert.False(t, ok, "SYSCALL entry duplicates promoted key %q", p)
	}

	// EXECVE entry: argc is int, argv values are strings.
	execve := slice.At(1).Map()
	assertStrEntry(t, execve, "type", "EXECVE")
	assertIntEntry(t, execve, "argc", 3)
	assertStrEntry(t, execve, "a0", "/bin/bash")
	assertStrEntry(t, execve, "a1", "-c")
	assertStrEntry(t, execve, "a2", "ls -la")
}

func TestConsumeLogs_PromotesFromFirstWhenNoSyscall(t *testing.T) {
	// Groups without a SYSCALL (USER_LOGIN here) promote from the first record.
	p, sink := newTestPipeline(t, defaultTestCfg())

	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		auditLine("USER_LOGIN", "5000", `pid=1234 uid=0 auid=1000 ses=2 res=success`),
		auditLine("EOE", "5000", ""),
	)))

	require.Equal(t, 1, sink.LogRecordCount())
	lr := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)

	assert.Equal(t, "auditd.user_login", lr.EventName())
	_, hasSyscall := lr.Attributes().Get("auditd.syscall")
	assert.False(t, hasSyscall, "auditd.syscall should be absent for non-SYSCALL events")

	assertIntAttr(t, lr, "auditd.pid", 1234)
	assertStrAttr(t, lr, "auditd.uid", "0")
	assertStrAttr(t, lr, "auditd.auid", "1000")
}

func TestConsumeLogs_IncludeRawMessagesOn(t *testing.T) {
	cfg := defaultTestCfg()
	cfg.IncludeRawMessages = true
	p, sink := newTestPipeline(t, cfg)

	origSyscall := auditLine("SYSCALL", "4821", execvePayload)
	origExecve := auditLine("EXECVE", "4821", `argc=1 a0="/bin/ls"`)
	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		origSyscall, origExecve, auditLine("EOE", "4821", ""),
	)))

	require.Equal(t, 1, sink.LogRecordCount())
	slice := recordsSlice(t, sink.AllLogs()[0])
	require.Equal(t, 2, slice.Len())

	for i, want := range []string{origSyscall, origExecve} {
		msg, ok := slice.At(i).Map().Get("message")
		require.True(t, ok, "entry %d missing `message`", i)
		assert.Equal(t, want, msg.AsString())
	}
}

func TestConsumeLogs_IncludeRawMessagesOff(t *testing.T) {
	p, sink := newTestPipeline(t, defaultTestCfg())
	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		auditLine("SYSCALL", "4821", execvePayload),
		auditLine("EOE", "4821", ""),
	)))

	require.Equal(t, 1, sink.LogRecordCount())
	entry := recordsSlice(t, sink.AllLogs()[0]).At(0).Map()
	_, hasMessage := entry.Get("message")
	assert.False(t, hasMessage, "default config must not emit `message` on entries")
	_, hasType := entry.Get("type")
	assert.True(t, hasType)
}

func TestConsumeLogs_TopLevelTimestampFromMsgHeader(t *testing.T) {
	p, sink := newTestPipeline(t, defaultTestCfg())
	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		`type=SYSCALL msg=audit(1797464242.000:9001): `+execvePayload,
		`type=EOE msg=audit(1797464242.000:9001):`,
	)))

	require.Equal(t, 1, sink.LogRecordCount())
	lr := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)

	assert.Equal(t, time.Unix(1797464242, 0).UTC(), lr.Timestamp().AsTime().UTC(),
		"LogRecord.Timestamp should come from primary msg=audit header")

	slice := recordsSlice(t, sink.AllLogs()[0])
	for i := 0; i < slice.Len(); i++ {
		_, hasTs := slice.At(i).Map().Get("timestamp")
		assert.False(t, hasTs, "entry %d must not have a per-record timestamp", i)
	}
}

func TestConsumeLogs_SameSerialDifferentHostsDoNotCollide(t *testing.T) {
	// Central-syslog scenario: two hosts both emit serial 42. Without
	// per-host bucketing the Reassembler would merge them.
	p, sink := newTestPipeline(t, defaultTestCfg())

	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogsWithHost("hostA",
		auditLine("SYSCALL", "42", execvePayload),
		auditLine("EXECVE", "42", `argc=1 a0="/bin/ls"`),
		auditLine("EOE", "42", ""),
	)))
	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogsWithHost("hostB",
		auditLine("SYSCALL", "42", execvePayload),
		auditLine("CWD", "42", `cwd="/tmp"`),
		auditLine("EOE", "42", ""),
	)))

	require.Equal(t, 2, sink.LogRecordCount(),
		"two hosts with same serial must emit two separate events")

	hosts := map[string]int{}
	for _, logs := range sink.AllLogs() {
		v, ok := logs.ResourceLogs().At(0).Resource().Attributes().Get("host.name")
		require.True(t, ok, "emitted record missing host.name on resource")
		hosts[v.AsString()]++
	}
	assert.Equal(t, map[string]int{"hostA": 1, "hostB": 1}, hosts)

	for _, logs := range sink.AllLogs() {
		assert.Equal(t, int64(42), serialOf(logs), "both events share serial 42")
	}
}

func TestConsumeLogs_HostnameLogAttrBucketsAndPropagates(t *testing.T) {
	// When hostname is on log attributes (syslog receiver / filelog operator
	// pattern) rather than on the resource, the processor must still (a)
	// bucket reassembly per host, and (b) surface host.name on the output
	// resource so downstream processors can map it to _sourceHost.
	p, sink := newTestPipeline(t, defaultTestCfg())

	// Two hosts, same serial — bucketing check.
	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogsWithHostAttr("web01",
		auditLine("SYSCALL", "99", execvePayload),
		auditLine("EOE", "99", ""),
	)))
	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogsWithHostAttr("web02",
		auditLine("SYSCALL", "99", execvePayload),
		auditLine("EOE", "99", ""),
	)))

	require.Equal(t, 2, sink.LogRecordCount(),
		"hostname log attribute alone must be enough to isolate reassembly")

	// Each emitted record carries the originating host on the resource.
	got := map[string]int{}
	for _, logs := range sink.AllLogs() {
		v, ok := logs.ResourceLogs().At(0).Resource().Attributes().Get("host.name")
		require.True(t, ok, "host.name must be propagated to resource from log attr")
		got[v.AsString()]++
	}
	assert.Equal(t, map[string]int{"web01": 1, "web02": 1}, got)
}

func TestConsumeLogs_PreservesExistingHostNameOnResource(t *testing.T) {
	// If host.name is already on the input resource (OTel-standard case),
	// a conflicting hostname log attribute must not clobber it.
	p, sink := newTestPipeline(t, defaultTestCfg())

	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("host.name", "canonical.example.com")
	sl := rl.ScopeLogs().AppendEmpty()
	for _, line := range []string{
		auditLine("SYSCALL", "7", execvePayload),
		auditLine("EOE", "7", ""),
	} {
		lr := sl.LogRecords().AppendEmpty()
		lr.Body().SetStr(line)
		lr.Attributes().PutStr("hostname", "noise") // intentional conflict
	}

	require.NoError(t, p.ConsumeLogs(context.Background(), logs))
	require.Equal(t, 1, sink.LogRecordCount())

	v, ok := sink.AllLogs()[0].ResourceLogs().At(0).Resource().Attributes().Get("host.name")
	require.True(t, ok)
	assert.Equal(t, "canonical.example.com", v.AsString(),
		"resource host.name must take precedence over log-attr hostname")
}

func TestEvictIdleHosts_RemovesStaleEntries(t *testing.T) {
	cfg := defaultTestCfg()
	cfg.HostIdleTimeout = 5 * time.Minute
	p, _ := newTestPipeline(t, cfg)
	clk := newFakeClock()
	p.now = clk.now

	pushOne := func(host, serial string) {
		require.NoError(t, p.ConsumeLogs(context.Background(), auditLogsWithHost(host,
			auditLine("SYSCALL", serial, execvePayload),
			auditLine("EOE", serial, ""),
		)))
	}

	pushOne("hostA", "1")
	pushOne("hostB", "2")
	assert.Equal(t, 2, p.countHostReassemblers())

	clk.advance(3 * time.Minute)
	p.evictIdleHosts()
	assert.Equal(t, 2, p.countHostReassemblers(), "below idle threshold → kept")

	clk.advance(3 * time.Minute) // 6 min total → past 5 min threshold
	p.evictIdleHosts()
	assert.Equal(t, 0, p.countHostReassemblers(), "past idle threshold → evicted")
}

func TestEvictIdleHosts_KeepsActiveHost(t *testing.T) {
	// lastActivity bumps on every push; a host actively pushed-to can't be
	// seen as idle.
	cfg := defaultTestCfg()
	cfg.HostIdleTimeout = 5 * time.Minute
	p, _ := newTestPipeline(t, cfg)
	clk := newFakeClock()
	p.now = clk.now

	pushOne := func(serial string) {
		require.NoError(t, p.ConsumeLogs(context.Background(), auditLogsWithHost("busy",
			auditLine("SYSCALL", serial, execvePayload),
			auditLine("EOE", serial, ""),
		)))
	}

	pushOne("1")
	clk.advance(4 * time.Minute)
	pushOne("2")                 // bumps lastActivity to t0+4m
	clk.advance(4 * time.Minute) // idle for only 4 min

	p.evictIdleHosts()
	assert.Equal(t, 1, p.countHostReassemblers(), "recent activity → kept")
}

func TestEvictIdleHosts_DisabledByZero(t *testing.T) {
	cfg := defaultTestCfg()
	cfg.HostIdleTimeout = 0
	p, _ := newTestPipeline(t, cfg)
	clk := newFakeClock()
	p.now = clk.now

	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogsWithHost("forever",
		auditLine("SYSCALL", "1", execvePayload),
		auditLine("EOE", "1", ""),
	)))

	clk.advance(72 * time.Hour)
	p.evictIdleHosts()
	assert.Equal(t, 1, p.countHostReassemblers(), "HostIdleTimeout=0 disables eviction")
}

func TestEvictIdleHosts_DrainsBufferedEvents(t *testing.T) {
	// A host with an incomplete (no-EOE) event in-flight gets its buffer
	// drained via Close → ReassemblyComplete when evicted. No silent drop.
	cfg := defaultTestCfg()
	cfg.HostIdleTimeout = 1 * time.Minute
	p, sink := newTestPipeline(t, cfg)
	clk := newFakeClock()
	p.now = clk.now

	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogsWithHost("dying",
		auditLine("SYSCALL", "42", execvePayload),
	)))
	assert.Equal(t, 0, sink.LogRecordCount(), "no EOE yet, nothing emitted")

	clk.advance(2 * time.Minute)
	p.evictIdleHosts()

	require.Equal(t, 1, sink.LogRecordCount(),
		"evicted host's buffered events must drain on Close")
	assert.Equal(t, int64(42), serialOf(sink.AllLogs()[0]))
	assert.Equal(t, 0, p.countHostReassemblers())
}

func TestMaintenanceGoroutineEvictsOnTimeout(t *testing.T) {
	// Real-time test: the maintenance goroutine driving Reassembler.Maintain()
	// flushes an EOE-less group within the configured Timeout.
	p, sink := newTestPipeline(t, &Config{
		Timeout:             50 * time.Millisecond,
		MaxInFlight:         100,
		MaintenanceInterval: 10 * time.Millisecond,
	})
	require.NoError(t, p.Start(context.Background(), componenttest.NewNopHost()))

	require.NoError(t, p.ConsumeLogs(context.Background(), auditLogs(
		auditLine("SYSCALL", "999", execvePayload),
	)))

	assertEventually(t, func() bool { return sink.LogRecordCount() == 1 }, time.Second)
	assert.Equal(t, int64(999), serialOf(sink.AllLogs()[0]))

	require.NoError(t, p.Shutdown(context.Background()))
}

// --- helpers ------------------------------------------------------------

// recordsSlice extracts the auditd.records slice from an emitted log's Body.
// Panics (via require) when the shape is wrong — callers use this when they
// already know the aggregation happened and just want the slice.
func recordsSlice(t *testing.T, logs plog.Logs) pcommon.Slice {
	t.Helper()
	require.Equal(t, 1, logs.LogRecordCount())
	lr := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	records, ok := lr.Body().Map().Get(outBodyKeyRecords)
	require.True(t, ok, "missing %s under Body", outBodyKeyRecords)
	require.Equal(t, pcommon.ValueTypeSlice, records.Type())
	return records.Slice()
}

func assertAggregatedShape(t *testing.T, logs plog.Logs, wantSerial int64, wantTypes []string) {
	t.Helper()
	require.Equal(t, 1, logs.LogRecordCount())
	lr := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	assertIntAttr(t, lr, outAttrSerial, wantSerial)

	slice := recordsSlice(t, logs)
	require.Equal(t, len(wantTypes), slice.Len())
	for i, wantType := range wantTypes {
		entry := slice.At(i)
		require.Equal(t, pcommon.ValueTypeMap, entry.Type(), "record %d not a map", i)
		gotType, ok := entry.Map().Get("type")
		require.True(t, ok, "record %d missing type", i)
		assert.Equal(t, wantType, gotType.AsString(), "record %d wrong type", i)
	}
}

func serialOf(logs plog.Logs) int64 {
	lr := logs.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	v, ok := lr.Attributes().Get(outAttrSerial)
	if !ok {
		return 0
	}
	if v.Type() == pcommon.ValueTypeInt {
		return v.Int()
	}
	if i, err := strconv.ParseInt(v.AsString(), 10, 64); err == nil {
		return i
	}
	return 0
}

func collectSerials(sink *consumertest.LogsSink) []int64 {
	got := make([]int64, 0, len(sink.AllLogs()))
	for _, logs := range sink.AllLogs() {
		got = append(got, serialOf(logs))
	}
	return got
}

// countHostReassemblers returns the number of active per-host Reassembler
// entries. Package-private so tests can observe internal state without
// exposing hostsMu to callers.
func (p *auditdAggregatorProcessor) countHostReassemblers() int {
	p.hostsMu.Lock()
	defer p.hostsMu.Unlock()
	return len(p.hosts)
}

func assertIntAttr(t *testing.T, lr plog.LogRecord, key string, want int64) {
	t.Helper()
	v, ok := lr.Attributes().Get(key)
	require.True(t, ok, "missing attribute %q", key)
	require.Equal(t, pcommon.ValueTypeInt, v.Type(), "attribute %q must be int, got %v", key, v.Type())
	assert.Equal(t, want, v.Int(), "attribute %q", key)
}

func assertStrAttr(t *testing.T, lr plog.LogRecord, key, want string) {
	t.Helper()
	v, ok := lr.Attributes().Get(key)
	require.True(t, ok, "missing attribute %q", key)
	require.Equal(t, pcommon.ValueTypeStr, v.Type(), "attribute %q must be string, got %v", key, v.Type())
	assert.Equal(t, want, v.Str(), "attribute %q", key)
}

func assertBoolAttr(t *testing.T, lr plog.LogRecord, key string, want bool) {
	t.Helper()
	v, ok := lr.Attributes().Get(key)
	require.True(t, ok, "missing attribute %q", key)
	require.Equal(t, pcommon.ValueTypeBool, v.Type(), "attribute %q must be bool, got %v", key, v.Type())
	assert.Equal(t, want, v.Bool(), "attribute %q", key)
}

func assertStrEntry(t *testing.T, m pcommon.Map, key, want string) {
	t.Helper()
	v, ok := m.Get(key)
	require.True(t, ok, "entry missing key %q", key)
	require.Equal(t, pcommon.ValueTypeStr, v.Type(), "entry key %q must be string", key)
	assert.Equal(t, want, v.Str(), "entry.%s", key)
}

func assertIntEntry(t *testing.T, m pcommon.Map, key string, want int64) {
	t.Helper()
	v, ok := m.Get(key)
	require.True(t, ok, "entry missing key %q", key)
	require.Equal(t, pcommon.ValueTypeInt, v.Type(), "entry key %q must be int", key)
	assert.Equal(t, want, v.Int(), "entry.%s", key)
}

func assertEventually(t *testing.T, fn func() bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}
