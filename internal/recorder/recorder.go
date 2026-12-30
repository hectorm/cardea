package recorder

import (
	"compress/flate"
	"compress/gzip"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/hectorm/cardea/internal/utils/disk"
)

var writerPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, flate.BestSpeed)
		return w
	},
}

var jsonOptions = json.JoinOptions(
	jsontext.AllowInvalidUTF8(true),
	json.Deterministic(true),
)

type AsciicastV3Recorder struct {
	path    string
	tmpPath string
	file    *os.File
	writer  *gzip.Writer
	pending int
	flush   *time.Timer
	touch   *time.Timer
	prev    time.Time
	paused  bool
	closed  bool
	mu      sync.Mutex
}

type AsciicastV3Header struct {
	Version   uint8              `json:"version"`
	Term      AsciicastV3Term    `json:"term"`
	Timestamp int64              `json:"timestamp"`
	Command   string             `json:"command,omitempty"`
	Title     string             `json:"title,omitempty"`
	Env       map[string]string  `json:"env,omitempty"`
	Cardea    *AsciicastV3Cardea `json:"cardea,omitempty"`
}

type AsciicastV3Term struct {
	Cols uint32 `json:"cols"`
	Rows uint32 `json:"rows"`
	Type string `json:"type,omitempty"`
}

type AsciicastV3Cardea struct {
	NodeID        string `json:"node_id,omitempty"`
	BackendTarget string `json:"backend_target"`
	BackendAddr   string `json:"backend_addr"`
	FrontendAddr  string `json:"frontend_addr"`
	SessionID     string `json:"session_id"`
	SessionSeq    uint64 `json:"session_seq"`
	Fingerprint   string `json:"fingerprint"`
	Comment       string `json:"comment,omitempty"`
}

type AsciicastV3Event [3]any

func NewAsciicastV3Header(title string) *AsciicastV3Header {
	return &AsciicastV3Header{
		Version:   3,
		Term:      AsciicastV3Term{Cols: 80, Rows: 24},
		Timestamp: time.Now().Unix(),
		Title:     title,
		Env:       map[string]string{},
	}
}

func NewAsciicastV3Recorder(path string) *AsciicastV3Recorder {
	path = filepath.Clean(path)
	return &AsciicastV3Recorder{
		path:    path,
		tmpPath: path + ".tmp",
	}
}

func (r *AsciicastV3Recorder) WriteHeader(header *AsciicastV3Header) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.paused = false
	if r.closed || r.writer != nil {
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(r.tmpPath), 0700); err != nil {
		return err
	}

	file, err := os.OpenFile(r.tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}

	if err := disk.LockFile(file); err != nil {
		slog.Warn("failed to get exclusive lock on file", "file", r.tmpPath, "error", err)
	}

	r.file = file
	r.writer = writerPool.Get().(*gzip.Writer)
	r.writer.Reset(file)
	r.prev = time.Now()

	headerBytes, err := json.Marshal(header, jsonOptions)
	if err != nil {
		return err
	}

	headerLine := append(headerBytes, '\n')
	if _, err := r.writer.Write(headerLine); err != nil {
		return err
	}

	r.pending += len(headerLine)
	r.scheduleFlush()
	r.scheduleTouch()

	return nil
}

func (r *AsciicastV3Recorder) WriteExit(exitStatus uint32) (err error) {
	defer func() {
		if cErr := r.Close(); err == nil && cErr != nil {
			err = cErr
		}
	}() // Next writes will be ignored

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed || r.writer == nil {
		return nil
	}

	now := time.Now()
	event := AsciicastV3Event{now.Sub(r.prev).Seconds(), "x", strconv.FormatUint(uint64(exitStatus), 10)}
	r.prev = now

	eventBytes, err := json.Marshal(event, jsonOptions)
	if err != nil {
		return err
	}

	eventLine := append(eventBytes, '\n')
	if _, err := r.writer.Write(eventLine); err != nil {
		return err
	}

	r.pending += len(eventLine)
	r.scheduleFlush()

	return nil
}

func (r *AsciicastV3Recorder) WriteResize(cols, rows uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed || r.paused || r.writer == nil {
		return nil
	}

	now := time.Now()
	event := AsciicastV3Event{now.Sub(r.prev).Seconds(), "r", fmt.Sprintf("%dx%d", cols, rows)}
	r.prev = now

	eventBytes, err := json.Marshal(event, jsonOptions)
	if err != nil {
		return err
	}

	eventLine := append(eventBytes, '\n')
	if _, err := r.writer.Write(eventLine); err != nil {
		return err
	}

	r.pending += len(eventLine)
	r.scheduleFlush()

	return nil
}

func (r *AsciicastV3Recorder) Write(p []byte) (n int, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed || r.paused || r.writer == nil {
		return len(p), nil
	}

	now := time.Now()
	event := AsciicastV3Event{now.Sub(r.prev).Seconds(), "o", string(p)}
	r.prev = now

	eventBytes, err := json.Marshal(event, jsonOptions)
	if err != nil {
		return 0, err
	}

	eventLine := append(eventBytes, '\n')
	if _, err := r.writer.Write(eventLine); err != nil {
		return 0, err
	}

	r.pending += len(eventLine)
	r.scheduleFlush()

	return len(p), nil
}

func (r *AsciicastV3Recorder) Pause(command string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed || r.paused || r.writer == nil {
		return nil
	}

	msg := "[recording paused]\r\n"
	if command != "" {
		msg = "$ " + command + "\r\n" + msg
	}

	now := time.Now()
	event := AsciicastV3Event{now.Sub(r.prev).Seconds(), "o", msg}
	r.prev = now

	eventBytes, err := json.Marshal(event, jsonOptions)
	if err != nil {
		return err
	}

	eventLine := append(eventBytes, '\n')
	if _, err := r.writer.Write(eventLine); err != nil {
		return err
	}

	r.pending += len(eventLine)
	r.scheduleFlush()

	r.paused = true
	return nil
}

func (r *AsciicastV3Recorder) Resume() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return
	}

	r.paused = false
}

func (r *AsciicastV3Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return nil
	}
	r.closed = true

	if r.flush != nil {
		r.flush.Stop()
		r.flush = nil
	}
	if r.touch != nil {
		r.touch.Stop()
		r.touch = nil
	}

	if r.writer == nil {
		return nil
	}

	wErr := r.writer.Close()
	writerPool.Put(r.writer)
	r.writer = nil

	_ = disk.UnlockFile(r.file)
	fErr := r.file.Close()
	r.file = nil

	if err := errors.Join(wErr, fErr); err != nil {
		return err
	}
	return os.Rename(r.tmpPath, r.path)
}

func (r *AsciicastV3Recorder) scheduleFlush() {
	const delay = 50 * time.Millisecond
	const threshold = 1024 // bytes

	if r.flush != nil {
		r.flush.Stop()
		r.flush = nil
	}

	if r.pending >= threshold {
		if r.writer != nil {
			_ = r.writer.Flush()
			r.pending = 0
		}
		return
	}

	r.flush = time.AfterFunc(delay, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.writer != nil {
			_ = r.writer.Flush()
			r.pending = 0
		}
		r.flush = nil
	})
}

func (r *AsciicastV3Recorder) scheduleTouch() {
	r.touch = time.AfterFunc(time.Minute, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.file == nil {
			r.touch = nil
			return
		}
		now := time.Now()
		_ = os.Chtimes(r.tmpPath, now, now)
		r.scheduleTouch()
	})
}
