package main

import (
	"context"
	"log/slog"

	"github.com/logoscore/logos-golang-module-core/pkg/mgmt"
	"github.com/logoscore/logos-golang-protocol/protocol"
)

var logLevels = []struct {
	value, label, description string
	level                     slog.Level
}{
	{"debug", "Debug", "Verbose bundler commands and diagnostics, plus everything below.", slog.LevelDebug},
	{"info", "Info", "Bundles accepted, packed, and reported, plus management changes.", slog.LevelInfo},
	{"warn", "Warn", "Schema mismatches and recoverable warnings, plus errors.", slog.LevelWarn},
	{"error", "Error", "Errors only.", slog.LevelError},
}

const defaultLogLevel = "info"

func logLevelOptions() []protocol.EnumOption {
	out := make([]protocol.EnumOption, len(logLevels))
	for i, l := range logLevels {
		out[i] = protocol.EnumOption{Value: l.value, Label: l.label, Description: l.description}
	}
	return out
}

func slogLevel(v any) slog.Level {
	for _, l := range logLevels {
		if l.value == v {
			return l.level
		}
	}
	return slog.LevelInfo
}

func newManagement(level *slog.LevelVar) (*mgmt.Server, error) {
	m := protocol.ManagementManifest{
		SchemaVersion: protocol.ManagementSchemaV1,
		Properties: []protocol.PropertySpec{
			{FieldSpec: protocol.FieldSpec{
				Key: "log_level", Type: protocol.FieldEnum, Label: "Log level",
				Description: "Level of crate's own output (stderr).",
				Group:       "Logging", Order: 2,
				Default: defaultLogLevel,
				Options: logLevelOptions(),
			}, Apply: protocol.ApplyLive},
		},
	}
	s, err := mgmt.New(m)
	if err != nil {
		return nil, err
	}
	s.OnApply(func(_ context.Context, values map[string]any) error {
		level.Set(slogLevel(values["log_level"]))
		return nil
	})
	return s, nil
}
