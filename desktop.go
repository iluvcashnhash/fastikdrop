package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// This file contains a local capability, like the receiver's private keys. It is
// never served over HTTP, included in logs, or left after a normal shutdown.
type dashboardHandoff struct {
	URL string `json:"url"`
}

func dashboardAddress(address string) (*url.URL, string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.Path != "/" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Opaque != "" {
		return nil, "", errors.New("invalid local dashboard address")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return nil, "", errors.New("invalid local dashboard port")
	}
	token, ok := strings.CutPrefix(u.Fragment, "admin=")
	decoded, err := hex.DecodeString(token)
	if !ok || err != nil || len(decoded) != 32 {
		return nil, "", errors.New("invalid local dashboard capability")
	}
	return u, token, nil
}

// The caller holds the installation directory lock until this file is removed.
func writeDashboard(dir, address string) error {
	if _, _, err := dashboardAddress(address); err != nil {
		return err
	}
	b, err := json.Marshal(dashboardHandoff{URL: address})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "dashboard-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, filepath.Join(dir, "dashboard.json"))
}

// A second Finder launch uses this handoff only after an authenticated loopback
// probe. Never follow redirects, resolve DNS, or use an HTTP proxy here.
func liveDashboard(dir string) (string, error) {
	path := filepath.Join(dir, "dashboard.json")
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return "", errors.New("dashboard handoff must be a private regular file")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var handoff dashboardHandoff
	if err = json.Unmarshal(b, &handoff); err != nil {
		return "", errors.New("invalid dashboard handoff")
	}
	u, token, err := dashboardAddress(handoff.URL)
	if err != nil {
		return "", err
	}
	u.Fragment = ""
	u.Path = "/api/admin/state"
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return "", errors.New("could not create dashboard probe")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	transport := &http.Transport{DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		return "", errors.New("previous dashboard is no longer reachable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") {
		return "", fmt.Errorf("previous dashboard rejected authentication (%d)", response.StatusCode)
	}
	var state struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&state); err != nil || state.Version == "" {
		return "", errors.New("previous dashboard returned an invalid response")
	}
	return handoff.URL, nil
}
