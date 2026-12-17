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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/processor"
)

func TestCreateDefaultConfig(t *testing.T) {
	cfg := createDefaultConfig()
	require.NotNil(t, cfg, "failed to create default config")
	assert.NoError(t, componenttest.CheckConfigStruct(cfg))

	c := cfg.(*Config)
	assert.Equal(t, defaultTimeout, c.Timeout)
	assert.Equal(t, defaultMaxInFlight, c.MaxInFlight)
	assert.Equal(t, defaultMaintenanceInterval, c.MaintenanceInterval)
	assert.Equal(t, defaultIncludeRawMessages, c.IncludeRawMessages)
	assert.NoError(t, c.Validate())
}

func TestCreateLogsProcessor(t *testing.T) {
	factory := NewFactory()
	cfg := factory.CreateDefaultConfig()

	params := processor.Settings{
		ID:                component.NewIDWithName(factory.Type(), ""),
		TelemetrySettings: componenttest.NewNopTelemetrySettings(),
	}
	lp, err := factory.CreateLogs(context.Background(), params, cfg, consumertest.NewNop())
	require.NoError(t, err, "cannot create logs processor")
	require.NotNil(t, lp)
}
