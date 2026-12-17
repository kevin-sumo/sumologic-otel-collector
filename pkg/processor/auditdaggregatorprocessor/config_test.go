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
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/otelcol/otelcoltest"
)

func TestValidate(t *testing.T) {
	cases := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{
			name: "defaults ok",
			cfg: Config{
				Timeout:             defaultTimeout,
				MaxInFlight:         defaultMaxInFlight,
				MaintenanceInterval: defaultMaintenanceInterval,
			},
		},
		{
			name:    "zero timeout",
			cfg:     Config{Timeout: 0, MaxInFlight: 1, MaintenanceInterval: time.Millisecond},
			wantErr: "timeout must be positive",
		},
		{
			name:    "zero max_in_flight",
			cfg:     Config{Timeout: time.Second, MaxInFlight: 0, MaintenanceInterval: time.Millisecond},
			wantErr: "max_in_flight must be positive",
		},
		{
			name:    "zero maintenance_interval",
			cfg:     Config{Timeout: time.Second, MaxInFlight: 1, MaintenanceInterval: 0},
			wantErr: "maintenance_interval must be positive",
		},
		{
			name:    "maintenance_interval >= timeout",
			cfg:     Config{Timeout: time.Second, MaxInFlight: 1, MaintenanceInterval: time.Second},
			wantErr: "maintenance_interval must be less than timeout",
		},
		{
			name:    "negative host_idle_timeout rejected",
			cfg:     Config{Timeout: time.Second, MaxInFlight: 1, MaintenanceInterval: time.Millisecond, HostIdleTimeout: -1},
			wantErr: "host_idle_timeout must be non-negative (0 disables eviction)",
		},
		{
			name: "zero host_idle_timeout accepted (disables eviction)",
			cfg: Config{
				Timeout:             time.Second,
				MaxInFlight:         1,
				MaintenanceInterval: time.Millisecond,
				HostIdleTimeout:     0,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.wantErr)
			}
		})
	}
}

func TestLoadConfig(t *testing.T) {
	factories, err := otelcoltest.NopFactories()
	require.NoError(t, err)

	factory := NewFactory()
	factories.Processors[factory.Type()] = factory

	cfg, err := otelcoltest.LoadConfig(filepath.Join("testdata", "auditd_aggregator_config.yaml"), factories)
	require.NoError(t, err)
	require.NotNil(t, cfg)

	got := cfg.Processors[component.NewID(Type)]
	assert.Equal(t, &Config{
		Timeout:             5 * time.Second,
		MaxInFlight:         500,
		MaintenanceInterval: 250 * time.Millisecond,
		IncludeRawMessages:  true,
		HostIdleTimeout:     15 * time.Minute,
	}, got)
}
