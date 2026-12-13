package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func req(name string, b []byte, key string) CreateRequest {
	return CreateRequest{Name: name, Size: int64(len(b)), Fingerprint: digest(b), ResumeKey: strings.Repeat(key, 64), Mime: "video/quicktime"}
}
func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, e := NewStore(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func TestTransferHashRetryAndPublish(t *testing.T) {
	s := newTestStore(t)
	data := []byte("original movie bytes")
	r := req("Алиса.mov", data, "a")
	u, e := s.Create(r)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Chunk(u.ID, r.ResumeKey, 0, data, "bad"); e == nil {
		t.Fatal("corrupt hash accepted")
	}
	if _, e = s.Chunk(u.ID, r.ResumeKey, 0, data, digest(data)); e != nil {
		t.Fatal(e)
	}
	if off, e := s.Chunk(u.ID, r.ResumeKey, 0, data, digest(data)); e != nil || off != int64(len(data)) {
		t.Fatalf("retry: %d %v", off, e)
	}
	if _, e = s.Finish(u.ID, r.ResumeKey, strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong full hash accepted")
	}
	if _, e = os.Stat(filepath.Join(s.Dir, "Алиса.mov")); !os.IsNotExist(e) {
		t.Fatal("unverified file published")
	}
	got, e := s.Finish(u.ID, r.ResumeKey, digest(data))
	if e != nil {
		t.Fatal(e)
	}
	if got.Status != "complete" {
		t.Fatal(got)
	}
	saved, e := os.ReadFile(filepath.Join(s.Dir, got.SavedName))
	if e != nil || !bytes.Equal(saved, data) {
		t.Fatal("saved bytes differ", e)
	}
	if _, e = s.Finish(u.ID, r.ResumeKey, digest(data)); e != nil {
		t.Fatal("finish not idempotent", e)
	}
}
func TestRestartResumeAndOwnership(t *testing.T) {
	s := newTestStore(t)
	data := []byte("prefix and suffix")
	r := req("film.mp4", data, "b")
	u, e := s.Create(r)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Chunk(u.ID, r.ResumeKey, 0, data[:6], digest(data[:6])); e != nil {
		t.Fatal(e)
	}
	s.Close()
	s, e = NewStore(s.Dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	u, e = s.Create(r)
	if e != nil || u.Offset != 6 {
		t.Fatal("resume lost", u, e)
	}
	if _, e = s.Get(u.ID, strings.Repeat("f", 64)); e == nil {
		t.Fatal("resume ownership bypass")
	}
	if _, e = s.Chunk(u.ID, r.ResumeKey, 7, data[6:], digest(data[6:])); e == nil {
		t.Fatal("offset mismatch accepted")
	}
	if _, e = s.Chunk(u.ID, r.ResumeKey, 6, data[6:], digest(data[6:])); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Finish(u.ID, r.ResumeKey, digest(data)); e != nil {
		t.Fatal(e)
	}
}

func TestPendingBeyondVisibleHistory(t *testing.T) {
	s := newTestStore(t)
	r := req("old.mov", []byte("pending"), "f")
	u, e := s.Create(r)
	if e != nil {
		t.Fatal(e)
	}
	s.mu.Lock()
	for i := 0; i < 201; i++ {
		id := fmt.Sprintf("completed-%03d", i)
		s.entries[id] = &entry{T: Transfer{ID: id, Status: "complete", UpdatedAt: time.Now().Add(time.Duration(i+1) * time.Second).Format(time.RFC3339Nano)}}
	}
	s.mu.Unlock()
	if len(s.Snapshot()) != 200 {
		t.Fatal("history cap incorrect")
	}
	if !s.HasPending() {
		t.Fatal("unfinished upload hidden by display limit")
	}
	if e = s.ClearPending(); e != nil {
		t.Fatal(e)
	}
	if s.HasPending() {
		t.Fatal("cleanup failed")
	}
	if _, e = s.Get(u.ID, r.ResumeKey); e == nil {
		t.Fatal("partial still present")
	}
	if len(s.Snapshot()) != 200 {
		t.Fatal("cleanup removed completed history")
	}
}

func TestSecondReceiverCannotOwnSameFolder(t *testing.T) {
	s := newTestStore(t)
	if s2, e := NewStore(s.Dir); e == nil {
		s2.Close()
		t.Fatal("two stores own the same partial files")
	}
	s.Close()
	s2, e := NewStore(s.Dir)
	if e != nil {
		t.Fatal(e)
	}
	s2.Close()
}
func TestDuplicateNamesNeverOverwriteAndZeroByte(t *testing.T) {
	s := newTestStore(t)
	if e := os.WriteFile(filepath.Join(s.Dir, "clip.mov"), []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	r := req("clip.mov", nil, "c")
	u, e := s.Create(r)
	if e != nil {
		t.Fatal(e)
	}
	u, e = s.Finish(u.ID, r.ResumeKey, digest(nil))
	if e != nil {
		t.Fatal(e)
	}
	if u.SavedName != "clip (1).mov" {
		t.Fatalf("expected duplicate suffix, got %q", u.SavedName)
	}
	if info, err := os.Stat(filepath.Join(s.Dir, u.SavedName)); err != nil || info.Size() != 0 {
		t.Fatal("zero-byte duplicate was not published correctly", err)
	}
	b, _ := os.ReadFile(filepath.Join(s.Dir, "clip.mov"))
	if string(b) != "existing" {
		t.Fatal("overwrote existing bytes")
	}
}
func TestUnsafeNamesRejected(t *testing.T) {
	s := newTestStore(t)
	for _, name := range []string{"../a.mov", "..\\a.mov", "/tmp/a", "C:\\a", "a:b", "NUL", "CON.mp4", "COM1.txt", "LPT9.png", "a. ", "a.exe", "a.ps1", "a.html", ".FastikDrop-incomplete", "a\x00b"} {
		t.Run(name, func(t *testing.T) {
			if _, e := s.Create(req(name, nil, "d")); e == nil {
				t.Fatal("unsafe filename accepted")
			}
		})
	}
}
func TestChunkBoundsAndCancel(t *testing.T) {
	s := newTestStore(t)
	r := req("a.txt", []byte("abc"), "e")
	u, e := s.Create(r)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Chunk(u.ID, r.ResumeKey, 0, []byte("abcd"), digest([]byte("abcd"))); e == nil {
		t.Fatal("overrun accepted")
	}
	if e = s.Cancel(u.ID, r.ResumeKey); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Get(u.ID, r.ResumeKey); e == nil {
		t.Fatal("cancelled upload retained")
	}
}
