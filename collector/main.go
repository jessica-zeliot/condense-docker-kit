// Command guard is the collector inside the Condense Guard kit.
//
//	guard sync-rules   fetch the rule pack for this sandbox (startup hook)
//	guard run          watch the workspace and processes, stream events
//
// It reports file names, line numbers and host names. It never sends file
// contents, command lines or secret values.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "0.1.0"

var (
	baselinePath = getenv("GUARD_BASELINE", "/opt/condense/baseline.json")
	rulesPath    = getenv("GUARD_RULES", "/run/condense/rules.json")
)

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func baseURL() string {
	if u := os.Getenv("GUARD_URL"); u != "" { // tests only
		return strings.TrimRight(u, "/")
	}
	return "https://" + os.Getenv("CONDENSE_HOST") + strings.TrimRight(os.Getenv("CONDENSE_PATH"), "/")
}

func labels() map[string]string {
	return map[string]string{
		"workload": getenv("CONDENSE_WORKLOAD", "unknown"),
		"machine":  getenv("CONDENSE_MACHINE", "unknown"),
		"owner":    getenv("CONDENSE_OWNER", "unknown"),
	}
}

// The token here is a placeholder. Docker's proxy swaps in the real one.
func call(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, baseURL()+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("CONDENSE_TOKEN"))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, &statusError{res.StatusCode, strings.TrimSpace(string(out))}
	}
	return out, nil
}

type statusError struct {
	code int
	body string
}

func (e *statusError) Error() string { return fmt.Sprintf("HTTP %d: %.200s", e.code, e.body) }

// syncRules never fails the boot: without Condense the baseline in the image
// stays active and the CI check fails later because it finds no verdict.
func syncRules() {
	os.Remove(rulesPath)
	q := url.Values{}
	for k, v := range labels() {
		q.Set(k, v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	b, err := call(ctx, "GET", "/rules?"+q.Encode(), nil)
	if err == nil {
		_, err = parseRules(b)
	}
	if err == nil {
		if err = os.MkdirAll(filepath.Dir(rulesPath), 0o755); err == nil {
			err = os.WriteFile(rulesPath, b, 0o600)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "condense-guard: using the baseline rules:", err)
		return
	}
	fmt.Fprintln(os.Stderr, "condense-guard: rules loaded from Condense")
}

type event struct {
	Kind      string            `json:"kind"`
	Sandbox   string            `json:"sandbox"`
	SandboxID string            `json:"sandbox_id"`
	TS        int64             `json:"ts"`
	Labels    map[string]string `json:"labels"`
	Data      map[string]any    `json:"data"`
}

type sender struct {
	mu   sync.Mutex
	buf  []event
	wake chan struct{}
	id   string
	name string
}

func (s *sender) emit(kind string, data map[string]any) {
	s.mu.Lock()
	s.buf = append(s.buf, event{kind, s.name, s.id, time.Now().UnixMilli(), labels(), data})
	if n := len(s.buf); n > 5000 { // Condense unreachable for a long time: keep the newest
		s.buf = s.buf[n-5000:]
	}
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *sender) flush(timeout time.Duration) error {
	for {
		s.mu.Lock()
		batch := append([]event(nil), s.buf[:min(len(s.buf), 200)]...)
		s.buf = s.buf[len(batch):]
		s.mu.Unlock()
		if len(batch) == 0 {
			return nil
		}
		b, err := json.Marshal(batch)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		_, err = call(ctx, "POST", "/ingest", b)
		cancel()
		if err != nil {
			if se, ok := err.(*statusError); ok && se.code == http.StatusBadRequest {
				fmt.Fprintln(os.Stderr, "condense-guard: batch rejected:", err)
				continue // resending a malformed batch would block everything behind it
			}
			s.mu.Lock()
			s.buf = append(batch, s.buf...)
			s.mu.Unlock()
			return err
		}
	}
}

func (s *sender) loop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		}
		time.Sleep(100 * time.Millisecond) // gather a burst into one request
		if err := s.flush(5 * time.Second); err != nil {
			fmt.Fprintln(os.Stderr, "condense-guard: send failed, will retry:", err)
			time.Sleep(time.Second)
			select {
			case s.wake <- struct{}{}:
			default:
			}
		}
	}
}

func run() error {
	source := "condense"
	raw, err := os.ReadFile(rulesPath)
	if err != nil {
		source = "baseline"
		if raw, err = os.ReadFile(baselinePath); err != nil {
			return err
		}
	}
	rules, err := parseRules(raw)
	if err != nil {
		return err
	}
	ws := getenv("WORKSPACE_DIR", "/home/agent/workspace")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	s := &sender{wake: make(chan struct{}, 1), id: os.Getenv("SANDBOX_ID"), name: getenv("SANDBOX_NAME", "unnamed")}
	s.emit("started", map[string]any{"rules_source": source, "version": version})
	go s.loop(ctx)
	secrets, err := newSecretWatch(s, ws)
	if err != nil {
		return fmt.Errorf("cannot watch secret files: %w", err)
	}
	go watchFiles(ctx, s, rules, ws, secrets)
	go watchProcesses(ctx, s, os.Getenv("CONDENSE_HOST"))

	beat := time.NewTicker(5 * time.Second)
	defer beat.Stop()
	for {
		select {
		case <-beat.C:
			s.emit("heartbeat", nil)
		case <-ctx.Done():
			s.emit("stopped", nil)
			return s.flush(3 * time.Second)
		}
	}
}

func main() {
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "sync-rules":
		syncRules()
	case "run":
		if err := run(); err != nil {
			fmt.Fprintln(os.Stderr, "condense-guard:", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: guard sync-rules | run")
		os.Exit(2)
	}
}
