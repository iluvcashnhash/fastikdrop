package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestReselectCurrentFolderKeepsActiveStore(t *testing.T) {
	for _, pending := range []bool{false, true} {
		a := testApp(t)
		original := a.store
		if pending {
			if _, err := original.Create(req("pending.mov", []byte("movie"), "b")); err != nil {
				t.Fatal(err)
			}
		}
		a.onSettings = func(string) error { t.Fatal("unchanged folder was persisted"); return nil }
		for _, suffix := range []string{string(os.PathSeparator), string(os.PathSeparator) + "."} {
			if err := a.changeFolder(original.Dir + suffix); err != nil {
				t.Fatalf("reselect current folder, pending=%v: %v", pending, err)
			}
			if a.store != original {
				t.Fatal("same folder replaced its active store")
			}
		}
	}
}

func testApp(t *testing.T) *App {
	t.Helper()
	return NewApp(newTestStore(t), "test-desktop", &CertificateBundle{}, []Address{{IP: "192.168.1.5", Label: "Wi-Fi"}}, 53317, 53318, "127.0.0.1:53319")
}
func apiRequest(h http.Handler, method, url, token, body, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, url, strings.NewReader(body))
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestPairOnceAndRoleSeparation(t *testing.T) {
	a := testApp(t)
	body := `{"code":"` + a.pairCode + `","deviceName":"iPhone"}`
	w := apiRequest(a.PhoneHandler(), "POST", "https://192.168.1.5:53317/api/pair", "", body, "https://192.168.1.5:53317")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var v map[string]any
	json.Unmarshal(w.Body.Bytes(), &v)
	token, _ := v["token"].(string)
	if token == "" {
		t.Fatal("no token")
	}
	w = apiRequest(a.PhoneHandler(), "POST", "https://192.168.1.5:53317/api/pair", "", body, "https://192.168.1.5:53317")
	if w.Code == 200 {
		t.Fatal("QR reused")
	}
	if w = apiRequest(a.AdminHandler(), "GET", "http://127.0.0.1:53319/api/admin/state", token, "", ""); w.Code != 401 {
		t.Fatal("phone authorized admin", w.Code)
	}
	if w = apiRequest(a.PhoneHandler(), "GET", "https://192.168.1.5:53317/api/session", a.adminToken, "", ""); w.Code != 401 {
		t.Fatal("admin authorized phone")
	}
}
func TestOriginHostAndAuthenticationGuards(t *testing.T) {
	a := testApp(t)
	for _, tc := range []struct{ url, origin string }{{"http://evil.test:53319/api/admin/new-pair", "http://evil.test:53319"}, {"http://127.0.0.1:53319/api/admin/new-pair", "https://attacker.test"}, {"http://127.0.0.1:53319/api/admin/new-pair", "null"}, {"http://127.0.0.1:53319/api/admin/new-pair", ""}} {
		w := apiRequest(a.AdminHandler(), "POST", tc.url, a.adminToken, `{}`, tc.origin)
		if w.Code == 200 {
			t.Fatal("host/origin bypass", tc)
		}
	}
	w := apiRequest(a.AdminHandler(), "GET", "http://127.0.0.1:53319/api/admin/state", "", "", "")
	if w.Code != 401 {
		t.Fatal("no auth", w.Code)
	}
	w = apiRequest(a.PhoneHandler(), "GET", "https://192.168.1.5:53317/api/admin/state", a.adminToken, "", "")
	if w.Code != 404 {
		t.Fatal("admin path on LAN", w.Code)
	}
	w = apiRequest(a.HelpHandler(), "POST", "http://192.168.1.5:53318/api/uploads", "", "{}", "")
	if w.Code < 400 {
		t.Fatal("plaintext uploads exposed", w.Code)
	}
}
func TestPairExpiry(t *testing.T) {
	a := testApp(t)
	a.pairExpires = time.Now().Add(-time.Minute)
	w := apiRequest(a.PhoneHandler(), "POST", "https://192.168.1.5:53317/api/pair", "", `{"code":"`+a.pairCode+`"}`, "https://192.168.1.5:53317")
	if w.Code == 200 {
		t.Fatal("expired QR accepted")
	}
}
func TestPhoneUploadHTTPFlow(t *testing.T) {
	a := testApp(t)
	w := apiRequest(a.PhoneHandler(), "POST", "https://192.168.1.5:53317/api/pair", "", `{"code":"`+a.pairCode+`"}`, "https://192.168.1.5:53317")
	var p map[string]any
	json.Unmarshal(w.Body.Bytes(), &p)
	tok, _ := p["token"].(string)
	data := []byte("hello real upload")
	cr := req("hello.txt", data, "a")
	raw, _ := json.Marshal(cr)
	w = apiRequest(a.PhoneHandler(), "POST", "https://192.168.1.5:53317/api/uploads", tok, string(raw), "https://192.168.1.5:53317")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var tr Transfer
	json.Unmarshal(w.Body.Bytes(), &tr)
	rr := httptest.NewRequest("PUT", "https://192.168.1.5:53317/api/uploads/"+tr.ID+"/chunk?offset=0", bytes.NewReader(data))
	rr.Header.Set("Origin", "https://192.168.1.5:53317")
	rr.Header.Set("Authorization", "Bearer "+tok)
	rr.Header.Set("X-Resume-Key", cr.ResumeKey)
	rr.Header.Set("X-Chunk-SHA256", digest(data))
	ww := httptest.NewRecorder()
	a.PhoneHandler().ServeHTTP(ww, rr)
	if ww.Code != 200 {
		t.Fatal(ww.Code, ww.Body.String())
	}
	rr = httptest.NewRequest("POST", "https://192.168.1.5:53317/api/uploads/"+tr.ID+"/finish", strings.NewReader(`{"sha256":"`+digest(data)+`"}`))
	rr.Header.Set("Content-Type", "application/json")
	rr.Header.Set("Origin", "https://192.168.1.5:53317")
	rr.Header.Set("Authorization", "Bearer "+tok)
	rr.Header.Set("X-Resume-Key", cr.ResumeKey)
	ww = httptest.NewRecorder()
	a.PhoneHandler().ServeHTTP(ww, rr)
	if ww.Code != 200 {
		t.Fatal(ww.Code, ww.Body.String())
	}
}
