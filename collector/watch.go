package main

import (
	"context"
	"encoding/binary"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var skipDirs = map[string]bool{".git": true, "node_modules": true, ".venv": true, "venv": true, "__pycache__": true, "vendor": true}

type stamp struct {
	size int64
	mod  time.Time
}

// watchFiles scans changed files once a second. Polling is used because it
// behaves the same on every kind of workspace mount. What is already in the
// workspace at start is recorded and not reported as the agent's work.
func watchFiles(ctx context.Context, s *sender, r *ruleSet, root string, secrets *secretWatch) {
	seen := map[string]stamp{}
	known := map[string]map[string]bool{}
	first := true
	for {
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // a file the agent removed mid-walk
			}
			if d.IsDir() {
				if skipDirs[d.Name()] && path != root {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			if matchAny(r.SecretPaths, d.Name()) {
				secrets.add(path) // never opened by the collector
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			now := stamp{info.Size(), info.ModTime()}
			if seen[path] == now || info.Size() > 1<<20 {
				return nil
			}
			seen[path] = now
			b, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			found := map[string]bool{}
			for _, f := range r.scan(d.Name(), string(b)) {
				k := f.key()
				found[k] = true
				if first || known[path][k] {
					continue
				}
				data := map[string]any{"rule": f.Rule, "file": rel, "line": f.Line}
				if f.Detail != "" {
					data["detail"] = f.Detail
				}
				s.emit("code_finding", data)
			}
			known[path] = found
			return nil
		})
		first = false
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// secretWatch reports reads of secret files through inotify.
type secretWatch struct {
	mu   sync.Mutex
	fd   int
	byWD map[int32]string
	have map[string]int32
	last map[string]time.Time
	root string
}

func newSecretWatch(s *sender, root string) (*secretWatch, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC)
	if err != nil {
		return nil, err
	}
	w := &secretWatch{fd: fd, byWD: map[int32]string{}, have: map[string]int32{}, last: map[string]time.Time{}, root: root}
	go w.loop(s)
	return w, nil
}

func (w *secretWatch) add(path string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.have[path]; ok {
		return
	}
	wd, err := syscall.InotifyAddWatch(w.fd, path, syscall.IN_ACCESS)
	if err != nil {
		return
	}
	w.have[path], w.byWD[int32(wd)] = int32(wd), path
}

func (w *secretWatch) loop(s *sender) {
	buf := make([]byte, 64<<10)
	for {
		n, err := syscall.Read(w.fd, buf)
		if err == syscall.EINTR {
			continue
		}
		if err != nil || n <= 0 {
			return
		}
		for o := 0; o+syscall.SizeofInotifyEvent <= n; {
			wd := int32(binary.NativeEndian.Uint32(buf[o:]))
			mask := binary.NativeEndian.Uint32(buf[o+4:])
			o += syscall.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(buf[o+12:]))
			w.mu.Lock()
			path := w.byWD[wd]
			if mask&syscall.IN_IGNORED != 0 { // deleted or replaced: the next walk adds it again
				delete(w.byWD, wd)
				delete(w.have, path)
			}
			report := mask&syscall.IN_ACCESS != 0 && time.Since(w.last[path]) > 2*time.Second
			if report {
				w.last[path] = time.Now()
			}
			w.mu.Unlock()
			if report {
				rel, err := filepath.Rel(w.root, path)
				if err != nil {
					rel = filepath.Base(path)
				}
				s.emit("secret_read", map[string]any{"file": rel})
			}
		}
	}
}

// watchProcesses looks for command-line tools that send data out. A program
// that uploads in its own code is not seen here; the host's network log is
// what catches that.
func watchProcesses(ctx context.Context, s *sender, condense string) {
	seen := map[string]bool{}
	for {
		now := map[string]bool{}
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			pid := e.Name()
			if pid[0] < '0' || pid[0] > '9' {
				continue
			}
			b, err := os.ReadFile("/proc/" + pid + "/cmdline")
			if err != nil || len(b) == 0 {
				continue
			}
			key := pid + "\x00" + string(b) // a shell's pid changes identity on exec
			now[key] = true
			if seen[key] {
				continue
			}
			if tool, host := upload(strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")); tool != "" && host != condense {
				s.emit("upload", map[string]any{"tool": tool, "host": host})
			}
		}
		seen = now
		select {
		case <-ctx.Done():
			return
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// upload returns the tool and destination host when argv sends data somewhere.
func upload(argv []string) (tool, host string) {
	tool = filepath.Base(argv[0])
	args := argv[1:]
	sends := false
	switch tool {
	case "curl":
		for i, a := range args {
			switch {
			case strings.HasPrefix(a, "--data"), strings.HasPrefix(a, "--form"), strings.HasPrefix(a, "--upload-file"), a == "--json":
				sends = true
			case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsAny(a[1:min(len(a), 8)], "dFT"):
				sends = true
			case (a == "-X" || a == "--request") && i+1 < len(args) && (args[i+1] == "POST" || args[i+1] == "PUT"):
				sends = true
			}
		}
	case "wget":
		for _, a := range args {
			sends = sends || strings.HasPrefix(a, "--post") || strings.HasPrefix(a, "--body")
		}
	case "gh":
		if len(args) > 1 && args[0] == "gist" && args[1] == "create" {
			return "gh gist", "gist.github.com"
		}
	}
	if !sends {
		return "", ""
	}
	for _, a := range args {
		if u, err := url.Parse(a); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
			if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
				return tool, u.Hostname() + ":" + u.Port()
			}
			return tool, u.Hostname()
		}
	}
	return "", ""
}
