package ingestor

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// maxPendingLine caps the buffer held for a line that never terminates with a
// newline (a malformed writer should not grow our memory unboundedly).
const maxPendingLine = 1 << 20 // 1 MiB

// Tailer passively follows one log file. It is non-blocking by construction:
//
//   - it reads by byte offset and never writes to the source file,
//   - log rotation (inode change) and truncation (size regression) are
//     re-synced cleanly on every poll,
//   - events are pushed into Out with a select/default: under backpressure the
//     tailer drops the event and increments Dropped instead of stalling.
type Tailer struct {
	Path      string
	Format    string // FormatAuto or an explicit format name
	Out       chan<- model.RequestEvent
	FromStart bool // when true, pre-existing content is read from byte 0
	Poll      time.Duration
	Logf      func(format string, args ...any)

	mu      sync.Mutex
	f       *os.File
	ref     os.FileInfo // identity of the currently-open file (rotation detection)
	offset  int64
	pending []byte // partial line carried between polls
	dropped uint64
	closed  bool
}

// Run follows the file until ctx is cancelled. It never returns an error:
// missing files are retried (they may appear later).
func (t *Tailer) Run(ctx context.Context) {
	interval := t.Poll
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.closeFile()
			return
		case <-tick.C:
			t.poll()
		}
	}
}

// Dropped reports how many events were dropped due to backpressure.
func (t *Tailer) Dropped() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dropped
}

func (t *Tailer) poll() {
	fi, err := os.Stat(t.Path)
	if err != nil {
		return // file absent (rotation gap, not yet created, ...): keep waiting
	}
	if !fi.Mode().IsRegular() {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	switch {
	case t.f == nil || !os.SameFile(t.ref, fi):
		// First open, or rotation: new inode at the same path.
		t.reopenLocked(fi)
	case fi.Size() < t.offset:
		// Truncation (copytruncate-style rotation): restart from byte 0.
		t.offset = 0
		t.pending = nil
		if _, seekErr := t.f.Seek(0, io.SeekStart); seekErr != nil {
			return
		}
	}

	avail := fi.Size() - t.offset
	if avail <= 0 {
		return
	}
	if _, err := t.f.Seek(t.offset, io.SeekStart); err != nil {
		return
	}
	buf := make([]byte, avail)
	n, rerr := io.ReadFull(t.f, buf)
	t.offset += int64(n)
	if rerr != nil && rerr != io.ErrUnexpectedEOF {
		return
	}

	data := append(t.pending, buf[:n]...)
	t.pending = nil
	for {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		line := data[:i]
		data = data[i+1:]
		t.consumeLocked(line)
	}
	if len(data) > maxPendingLine {
		t.pending = nil // runaway line: drop it
		t.dropped++
		return
	}
	t.pending = data
}

func (t *Tailer) reopenLocked(fi os.FileInfo) {
	if t.f != nil {
		_ = t.f.Close()
	}
	f, err := os.Open(t.Path)
	if err != nil {
		t.f, t.ref = nil, nil
		return
	}
	t.f = f
	t.ref = fi
	t.pending = nil
	if t.FromStart {
		t.offset = 0
	} else {
		t.offset = fi.Size()
	}
}

func (t *Tailer) consumeLocked(line []byte) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return
	}
	ev, ok := ParseLine(line, t.Format)
	if !ok {
		return
	}
	if t.Out == nil {
		return
	}
	select {
	case t.Out <- *ev:
	default:
		// Non-blocking contract: drop under backpressure, count, never stall.
		t.dropped++
		if t.dropped == 1 || t.dropped%1000 == 0 {
			if t.Logf != nil {
				t.Logf("ingestor: %s backpressure, dropped=%d", t.Path, t.dropped)
			}
		}
	}
}

func (t *Tailer) closeFile() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	if t.f != nil {
		_ = t.f.Close()
		t.f = nil
	}
}

// DirWatcher watches directories (and explicit files) for JSON access logs and
// spawns one Tailer per discovered file. It is the single ingestion entrypoint
// used by cmd/server.
type DirWatcher struct {
	Paths     []string // directories or explicit log files
	Format    string
	Out       chan<- model.RequestEvent
	FromStart bool
	Poll      time.Duration // directory rescan interval
	Logf      func(format string, args ...any)

	mu      sync.Mutex
	tailers map[string]*Tailer
}

// NewDirWatcher builds a watcher; nil Logf defaults to a no-op.
func NewDirWatcher(paths []string, format string, out chan<- model.RequestEvent, fromStart bool, logf func(string, ...any)) *DirWatcher {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &DirWatcher{
		Paths:     paths,
		Format:    format,
		Out:       out,
		FromStart: fromStart,
		Poll:      2 * time.Second,
		Logf:      logf,
		tailers:   make(map[string]*Tailer),
	}
}

// Run rescans the configured paths until ctx is cancelled, starting tailers
// for newly discovered *.log / *.json files.
func (w *DirWatcher) Run(ctx context.Context) {
	var wg sync.WaitGroup
	interval := w.Poll
	if interval <= 0 {
		interval = 2 * time.Second
	}
	w.scan(ctx, &wg)

	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-tick.C:
			w.scan(ctx, &wg)
		}
	}
}

func (w *DirWatcher) scan(ctx context.Context, wg *sync.WaitGroup) {
	for _, p := range w.Paths {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if fi.Mode().IsRegular() {
			w.ensureTailer(ctx, p, wg)
			continue
		}
		if !fi.Mode().IsDir() {
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if strings.HasSuffix(name, ".log") || strings.HasSuffix(name, ".json") {
				w.ensureTailer(ctx, filepath.Join(p, name), wg)
			}
		}
	}
}

func (w *DirWatcher) ensureTailer(ctx context.Context, path string, wg *sync.WaitGroup) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, exists := w.tailers[path]; exists {
		return
	}
	t := &Tailer{
		Path:      path,
		Format:    w.Format,
		Out:       w.Out,
		FromStart: w.FromStart,
		Poll:      250 * time.Millisecond,
		Logf:      w.Logf,
	}
	w.tailers[path] = t
	wg.Add(1)
	go func() {
		defer wg.Done()
		t.Run(ctx)
	}()
	w.Logf("ingestor: tailing %s", path)
}
