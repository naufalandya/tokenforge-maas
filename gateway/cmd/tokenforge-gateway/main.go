package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/naufalandya/tokenforge-gateway/internal/limiter"
	"github.com/naufalandya/tokenforge-gateway/internal/proxy"
)

var version = "1.0.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "serve":
		if err := runServe(os.Args[2:]); err != nil {
			log.Fatalf("tokenforge-gateway: %v", err)
		}
	case "version", "--version", "-v":
		fmt.Printf("tokenforge-gateway %s (%s %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	case "healthcheck":
		if err := runHealthcheck(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println(`tokenforge-gateway — Sovereign Go 1.25 Edge Data Plane

Usage:
  tokenforge-gateway serve [flags]
  tokenforge-gateway version
  tokenforge-gateway healthcheck [--url http://127.0.0.1:8081/edge/health]

Example:
  tokenforge-gateway serve --addr :8081 --upstream http://127.0.0.1:8080 --shadow-rate 0.1`)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)

	addr := fs.String("addr", envString("TOKENFORGE_GATEWAY_ADDR", ":8081"), "HTTP listen address")
	upstream := fs.String("upstream", envString("TOKENFORGE_UPSTREAM_URL", "http://127.0.0.1:8080"), "TokenForge Security Engine upstream URL")
	shadowUpstream := fs.String("shadow-upstream", envString("TOKENFORGE_SHADOW_UPSTREAM", ""), "Optional shadow replay upstream URL")
	shadowRate := fs.Float64("shadow-rate", envFloat("TOKENFORGE_SHADOW_RATE", 0.1), "Shadow replay sample rate [0.0..1.0]")
	shadowWorkers := fs.Int("shadow-workers", envInt("TOKENFORGE_SHADOW_WORKERS", 4), "Async shadow worker count")
	shadowQueue := fs.Int("shadow-queue", envInt("TOKENFORGE_SHADOW_QUEUE", 128), "Bounded shadow queue capacity")
	shadowTimeout := fs.Duration("shadow-timeout", 5*time.Second, "Per-request shadow upstream timeout")

	initialLimit := fs.Int("initial-limit", 24, "Gradient2 initial concurrency limit")
	minLimit := fs.Int("min-limit", 4, "Gradient2 minimum concurrency limit")
	maxLimit := fs.Int("max-limit", 256, "Gradient2 maximum concurrency limit")
	codelTarget := fs.Duration("codel-target", 50*time.Millisecond, "CoDel target queue sojourn delay")
	codelInterval := fs.Duration("codel-interval", 100*time.Millisecond, "CoDel observation interval")
	maxQueue := fs.Int("max-queue", 64, "CoDel maximum waiting queue depth")
	upstreamTimeout := fs.Duration("upstream-timeout", 60*time.Second, "Primary upstream request timeout")

	if err := fs.Parse(args); err != nil {
		return err
	}

	edge, err := proxy.NewEdgeProxy(proxy.EdgeConfig{
		UpstreamURL:       *upstream,
		ShadowUpstreamURL: *shadowUpstream,
		ShadowRate:        *shadowRate,
		ShadowWorkers:     *shadowWorkers,
		ShadowQueueSize:   *shadowQueue,
		ShadowTimeout:     *shadowTimeout,
		UpstreamTimeout:   *upstreamTimeout,
		Version:           version,
		LimiterConfig: limiter.Gradient2Config{
			InitialLimit: *initialLimit,
			MinLimit:     *minLimit,
			MaxLimit:     *maxLimit,
		},
		CoDelConfig: limiter.CoDelConfig{
			TargetDelay:   *codelTarget,
			Interval:      *codelInterval,
			MaxQueueDepth: *maxQueue,
		},
	})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           edge,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf(
			"tokenforge-gateway %s listening on %s -> upstream=%s shadow=%q (rate=%.2f)",
			version, *addr, *upstream, *shadowUpstream, *shadowRate,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Printf("tokenforge-gateway shutting down gracefully...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		edge.Close(shutdownCtx)
		return nil
	}
}

func runHealthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	target := fs.String("url", "http://127.0.0.1:8081/edge/health", "Edge health endpoint URL")
	timeout := fs.Duration("timeout", 3*time.Second, "Healthcheck timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client := &http.Client{Timeout: *timeout}
	resp, err := client.Get(*target)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func envString(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envFloat(key string, fallback float64) float64 {
	if v := os.Getenv(key); v != "" {
		if parsed, err := strconv.ParseFloat(v, 64); err == nil {
			return parsed
		}
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil {
			return parsed
		}
	}
	return fallback
}
