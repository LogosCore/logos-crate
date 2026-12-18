// Command crate is a pure-bundle factory that packages Logos build artifacts
// and user-uploaded files into general-purpose containers: ZIP, TAR.GZ, 7z,
// RAR, ISO, VHD, VHDX, and HTML smuggling pages.
package main

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/logoscore/logos-golang-factory-core/pkg/factory"
	"github.com/logoscore/logos-golang-module-core/pkg/lifecycle"
	"github.com/logoscore/logos-golang-module-core/pkg/logging"
	"github.com/logoscore/logos-golang-module-core/pkg/logstream"
	"github.com/logoscore/logos-golang-module-core/pkg/module"
)

// version is reported at registration; set with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	instance := env("FACTORY_ID", "crate-local")

	var level slog.LevelVar
	logs := logstream.New(instance)
	logger, err := logging.New(os.Getenv("LOG_FORMAT"), os.Stderr, &level, logs)
	if err != nil {
		log.Fatalf("logging: %v", err)
	}
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	slog.Info("starting crate bundle factory", "instance", instance, "version", version)
	mgmtSrv, err := newManagement(&level)
	if err != nil {
		fatal("management", "err", err)
	}
	broker, err := module.BrokerURL(nil)
	if err != nil {
		fatal("config", "err", err)
	}
	schema := buildSchema
	err = factory.Run(ctx, factory.Config{
		Config: module.Config{
			AMQPURL: broker,
			Identity: lifecycle.Identity{
				ModuleName:  "crate",
				Instance:    instance,
				Version:     version,
				Description: "General-purpose bundle factory: ZIP, TAR.GZ, 7z, RAR, ISO, VHD, VHDX, and HTML smuggling",
				Icon:        icon,
				IconLight:   iconLight,
			},
			Management: mgmtSrv,
			Logs:       logs,
		},
		Build:               &schema,
		Dev:                 envBool("FACTORY_DEV"),
		Builder:             &crateBuilder{},
		MaxConcurrentBuilds: 4,
		CoreURL:             env("LOGOS_CORE_BASE_URL", "http://localhost:8002"),
	})
	if err != nil {
		fatal("control plane failed", "err", err)
	}
	slog.Info("bye")
}

func fatal(msg string, args ...any) {
	slog.Error(msg, args...)
	os.Exit(1)
}

func envBool(key string) bool {
	v := os.Getenv(key)
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		fatal("config", "err", fmt.Errorf("%s: %q is not true or false", key, v))
	}
	return b
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
