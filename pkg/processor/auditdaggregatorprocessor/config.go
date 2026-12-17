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
	"errors"
	"time"
)

// Config holds configuration for the auditd aggregator processor.
type Config struct {
	// Timeout is how long to wait for additional records in a group before
	// flushing an incomplete event. Groups are also flushed when an EOE
	// record is received.
	Timeout time.Duration `mapstructure:"timeout"`

	// MaxInFlight caps the number of distinct serial numbers buffered
	// simultaneously. When exceeded, the oldest pending group is evicted.
	MaxInFlight int `mapstructure:"max_in_flight"`

	// MaintenanceInterval is the period between background checks that
	// evict timed-out or over-capacity groups.
	MaintenanceInterval time.Duration `mapstructure:"maintenance_interval"`

	// IncludeRawMessages, when true, adds a `message` field to each
	// auditd.records[i] entry containing the full reconstructed
	// "type=X msg=audit(TS:SEQ): ..." line as originally emitted by the
	// kernel. Useful for debugging; costs bytes on the wire so defaults off.
	IncludeRawMessages bool `mapstructure:"include_raw_messages"`

	// HostIdleTimeout bounds how long an idle per-host Reassembler sticks
	// around after its last activity. Each originating host gets its own
	// Reassembler so that same-serial events from different hosts don't
	// collide; this timeout keeps that map from growing without bound in
	// deployments that see many transient hosts. Set to 0 to disable
	// eviction entirely.
	HostIdleTimeout time.Duration `mapstructure:"host_idle_timeout"`
}

const (
	defaultTimeout             = 2 * time.Second
	defaultMaxInFlight         = 1000
	defaultMaintenanceInterval = 500 * time.Millisecond
	defaultIncludeRawMessages  = false
	defaultHostIdleTimeout     = 10 * time.Minute
)

// Validate checks the Config for internal consistency.
func (c *Config) Validate() error {
	if c.Timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	if c.MaxInFlight <= 0 {
		return errors.New("max_in_flight must be positive")
	}
	if c.MaintenanceInterval <= 0 {
		return errors.New("maintenance_interval must be positive")
	}
	if c.MaintenanceInterval >= c.Timeout {
		return errors.New("maintenance_interval must be less than timeout")
	}
	if c.HostIdleTimeout < 0 {
		return errors.New("host_idle_timeout must be non-negative (0 disables eviction)")
	}
	return nil
}
