package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDashboardHandoffReopensOnlyAuthenticatedReceiver(t *testing.T) {
	a := testApp(t)
	s := httptest.NewServer(a.AdminHandler())
	defer s.Close()
	a.adminHost = strings.TrimPrefix(s.URL, "http://")
	dir := t.TempDir()
	address := s.URL + "/#admin=" + a.adminToken
	if err := writeDashboard(dir, address); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, "dashboard.json"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("dashboard capability is not private: %o", info.Mode().Perm())
	}
	got, err := liveDashboard(dir)
	if err != nil || got != address {
		t.Fatalf("could not recover authenticated dashboard: %q, %v", got, err)
	}
	a.adminToken = strings.Repeat("b", 64)
	if _, err := liveDashboard(dir); err == nil {
		t.Fatal("stale token reopened a receiver")
	}
}

func TestDashboardHandoffRejectsExternalTargetsAndRedirects(t *testing.T) {
	dir := t.TempDir()
	const token = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	for _, address := range []string{
		"https://example.com/#admin=" + token,
		"http://192.168.1.1:1234/#admin=" + token,
		"http://localhost:1234/#admin=" + token,
		"http://127.0.0.1:1234/another#admin=" + token,
		"http://user@127.0.0.1:1234/#admin=" + token,
		"http://127.0.0.1:1234/?target=x#admin=" + token,
		"http://127.0.0.1:1234/#admin=bad-token",
	} {
		if err := writeDashboard(dir, address); err == nil {
			t.Fatalf("persisted unsafe dashboard: %s", address)
		}
		body, _ := json.Marshal(map[string]string{"url": address})
		if err := os.WriteFile(filepath.Join(dir, "dashboard.json"), body, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := liveDashboard(dir); err == nil {
			t.Fatalf("accepted unsafe dashboard: %s", address)
		}
	}
	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Store(true)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"0.1.0"}`))
	}))
	defer target.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer s.Close()
	if err := writeDashboard(dir, s.URL+"/#admin="+token); err != nil {
		t.Fatal(err)
	}
	if _, err := liveDashboard(dir); err == nil {
		t.Fatal("accepted a redirected dashboard")
	}
	if redirected.Load() {
		t.Fatal("dashboard probe followed a redirect")
	}
}

func TestDashboardHandoffRejectsReadableOrNonregularFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission and symlink behavior")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "dashboard.json")
	a := testApp(t)
	s := httptest.NewServer(a.AdminHandler())
	defer s.Close()
	a.adminHost = strings.TrimPrefix(s.URL, "http://")
	body, _ := json.Marshal(map[string]string{"url": s.URL + "/#admin=" + a.adminToken})
	if err := os.WriteFile(p, body, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := liveDashboard(dir); err == nil {
		t.Fatal("accepted publicly readable dashboard capability")
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := liveDashboard(dir); err != nil {
		t.Fatalf("valid handoff must be usable once private: %v", err)
	}
	target := filepath.Join(dir, "real-dashboard.json")
	if err := os.Rename(p, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if _, err := liveDashboard(dir); err == nil {
		t.Fatal("accepted symbolic dashboard path")
	}
}
