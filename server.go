package main

import (
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

//go:embed web/*
var webAssets embed.FS

const Version = "0.1.0"

type Address struct{ IP, Label string }
type session struct{ Expires, Seen time.Time }
type App struct {
	mu                   sync.RWMutex
	store                *Store
	deviceName           string
	cert                 *CertificateBundle
	addresses            []Address
	phonePort, helpPort  int
	adminHost            string
	pairCode, adminToken string
	pairExpires          time.Time
	sessions             map[string]session
	failures             map[string][]time.Time
	onStop               func()
	onSettings           func(string) error
}

func mustSecret() string {
	s, e := randomHex(32)
	if e != nil {
		panic(e)
	}
	return s
}
func NewApp(s *Store, name string, cert *CertificateBundle, addresses []Address, phonePort, helpPort int, adminHost string) *App {
	return &App{store: s, deviceName: name, cert: cert, addresses: addresses, phonePort: phonePort, helpPort: helpPort, adminHost: adminHost, pairCode: mustSecret(), adminToken: mustSecret(), pairExpires: time.Now().Add(10 * time.Minute), sessions: map[string]session{}, failures: map[string][]time.Time{}}
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func apiError(w http.ResponseWriter, e error) {
	var ae *AppError
	if errors.As(e, &ae) {
		v := map[string]any{"error": ae.Message, "code": ae.Code}
		if ae.Offset != nil {
			v["offset"] = *ae.Offset
		}
		writeJSON(w, ae.Status, v)
		return
	}
	log.Printf("operation failed: %v", e)
	writeJSON(w, 500, map[string]any{"error": "Не удалось выполнить операцию. Проверьте свободное место и права на папку на ноутбуке.", "code": "io_error"})
}
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || mt != "application/json" {
		apiError(w, fault(415, "json_required", "Ожидается JSON."))
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	if e = dec.Decode(v); e != nil {
		apiError(w, fault(400, "bad_json", "Неверный формат запроса."))
		return false
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		apiError(w, fault(400, "bad_json", "Лишние данные в запросе."))
		return false
	}
	return true
}
func secureHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}
func (a *App) validHost(host string, port int) bool {
	for _, ad := range a.addresses {
		if host == net.JoinHostPort(ad.IP, strconv.Itoa(port)) {
			return true
		}
	}
	return host == net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}
func (a *App) guard(kind string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secureHeaders(w)
		scheme := "https"
		valid := a.validHost(r.Host, a.phonePort)
		if kind == "admin" {
			scheme = "http"
			valid = r.Host == a.adminHost
		} else if kind == "help" {
			scheme = "http"
			valid = a.validHost(r.Host, a.helpPort)
		}
		if !valid {
			apiError(w, fault(403, "host_rejected", "Неверный адрес подключения."))
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			if r.Header.Get("Origin") != scheme+"://"+r.Host {
				apiError(w, fault(403, "origin_rejected", "Запрос с другой страницы отклонён."))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
func (a *App) authorized(r *http.Request, admin bool) bool {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" || tok == r.Header.Get("Authorization") {
		return false
	}
	if admin {
		return safeEqual(tok, a.adminToken)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[tok]
	if !ok || time.Now().After(s.Expires) {
		delete(a.sessions, tok)
		return false
	}
	s.Seen = time.Now()
	a.sessions[tok] = s
	return true
}
func assetsHandler(index string, allowed map[string]bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "" {
			name = index
		}
		if !allowed[name] {
			http.NotFound(w, r)
			return
		}
		b, e := webAssets.ReadFile("web/" + name)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		ct := mime.TypeByExtension(path.Ext(name))
		if ct == "" {
			ct = "application/octet-stream"
		}
		w.Header().Set("Content-Type", ct)
		if r.Method != "HEAD" {
			_, _ = w.Write(b)
		}
	}
}
func (a *App) AdminHandler() http.Handler {
	assets := assetsHandler("admin.html", map[string]bool{"admin.html": true, "admin.js": true, "styles.css": true, "icon.svg": true})
	return a.guard("admin", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			assets(w, r)
			return
		}
		if !a.authorized(r, true) {
			apiError(w, fault(401, "unauthorized", "Откройте панель из окна программы FastikDrop."))
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/admin/state":
			a.sendState(w)
		case r.Method == "POST" && r.URL.Path == "/api/admin/new-pair":
			a.mu.Lock()
			a.pairCode = mustSecret()
			a.pairExpires = time.Now().Add(10 * time.Minute)
			a.mu.Unlock()
			a.sendState(w)
		case r.Method == "POST" && r.URL.Path == "/api/admin/clear-partials":
			a.mu.RLock()
			e := a.store.ClearPending()
			a.mu.RUnlock()
			if e != nil {
				apiError(w, e)
				return
			}
			a.sendState(w)
		case r.Method == "GET" && r.URL.Path == "/api/admin/profile":
			w.Header().Set("Content-Type", "application/x-apple-aspen-config")
			w.Header().Set("Content-Disposition", `attachment; filename="FastikDrop.mobileconfig"`)
			_, _ = w.Write(a.cert.MobileConfig)
		case r.Method == "POST" && r.URL.Path == "/api/admin/settings":
			var v struct {
				SaveDir string `json:"saveDir"`
			}
			if !decodeJSON(w, r, &v) {
				return
			}
			if e := a.changeFolder(v.SaveDir); e != nil {
				apiError(w, e)
				return
			}
			a.sendState(w)
		case r.Method == "POST" && r.URL.Path == "/api/admin/choose-folder":
			a.mu.RLock()
			dir := a.store.Dir
			a.mu.RUnlock()
			dir, e := chooseFolder(dir)
			if e != nil {
				apiError(w, e)
				return
			}
			if dir != "" {
				if e = a.changeFolder(dir); e != nil {
					apiError(w, e)
					return
				}
			}
			a.sendState(w)
		case r.Method == "POST" && r.URL.Path == "/api/admin/open-folder":
			a.mu.RLock()
			dir := a.store.Dir
			a.mu.RUnlock()
			if e := openFolder(dir); e != nil {
				apiError(w, e)
				return
			}
			writeJSON(w, 200, map[string]bool{"ok": true})
		case r.Method == "POST" && r.URL.Path == "/api/admin/stop":
			writeJSON(w, 200, map[string]bool{"ok": true})
			if a.onStop != nil {
				go func() { time.Sleep(250 * time.Millisecond); a.onStop() }()
			}
		default:
			http.NotFound(w, r)
		}
	}))
}
func (a *App) changeFolder(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fault(400, "invalid_folder", "Выберите папку.")
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	dir = absolute
	a.mu.Lock()
	defer a.mu.Unlock()
	if dir == a.store.Dir {
		return nil
	}
	// Finder aliases, case-insensitive volumes and /var -> /private/var may
	// spell the already locked directory differently. Reselecting it is a no-op.
	if selected, err := os.Stat(dir); err == nil {
		if current, err := os.Stat(a.store.Dir); err == nil && os.SameFile(selected, current) {
			return nil
		}
	}
	if a.store.HasPending() {
		return fault(409, "transfers_pending", "Сначала завершите или отмените незавершённые передачи.")
	}
	s, e := NewStore(dir)
	if e != nil {
		return e
	}
	if a.onSettings != nil {
		if e = a.onSettings(s.Dir); e != nil {
			s.Close()
			return e
		}
	}
	old := a.store
	a.store = s
	old.Close()
	return nil
}
func (a *App) sendState(w http.ResponseWriter) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	urls := []map[string]string{}
	if a.pairCode != "" && time.Now().Before(a.pairExpires) {
		for _, ad := range a.addresses {
			u := fmt.Sprintf("https://%s:%d/#code=%s", ad.IP, a.phonePort, url.QueryEscape(a.pairCode))
			png, e := qrcode.Encode(u, qrcode.Medium, 320)
			if e != nil {
				apiError(w, e)
				return
			}
			urls = append(urls, map[string]string{"label": ad.Label + " · " + ad.IP, "url": u, "qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), "helpURL": fmt.Sprintf("http://%s:%d/", ad.IP, a.helpPort)})
		}
	}
	connected := false
	for _, s := range a.sessions {
		if time.Now().Before(s.Expires) {
			connected = true
			break
		}
	}
	writeJSON(w, 200, map[string]any{"version": Version, "deviceName": a.deviceName, "saveDir": a.store.Dir, "phoneURLs": urls, "pairExpiresAt": a.pairExpires.UTC().Format(time.RFC3339), "certificateFingerprint": a.cert.Fingerprint, "certificateName": a.cert.DisplayName, "transfers": a.store.Snapshot(), "phoneConnected": connected, "hasPending": a.store.HasPending()})
}
func (a *App) PhoneHandler() http.Handler {
	assets := assetsHandler("index.html", map[string]bool{"index.html": true, "app.js": true, "styles.css": true, "sha256.js": true, "icon.svg": true})
	return a.guard("phone", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			assets(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/admin/") {
			http.NotFound(w, r)
			return
		}
		if r.Method == "POST" && r.URL.Path == "/api/pair" {
			a.pair(w, r)
			return
		}
		if !a.authorized(r, false) {
			apiError(w, fault(401, "session_expired", "Подключение истекло. Обновите QR-код на ноутбуке и отсканируйте его снова."))
			return
		}
		if r.Method == "GET" && r.URL.Path == "/api/session" {
			writeJSON(w, 200, map[string]any{"deviceName": a.deviceName, "chunkSize": ChunkSize, "maxFileSize": MaxFileSize})
			return
		}
		if r.Method == "POST" && r.URL.Path == "/api/uploads" {
			var cr CreateRequest
			if !decodeJSON(w, r, &cr) {
				return
			}
			a.mu.RLock()
			t, e := a.store.Create(cr)
			a.mu.RUnlock()
			if e != nil {
				apiError(w, e)
				return
			}
			writeJSON(w, 200, t)
			return
		}
		segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(segments) < 3 || segments[0] != "api" || segments[1] != "uploads" {
			http.NotFound(w, r)
			return
		}
		id := segments[2]
		key := r.Header.Get("X-Resume-Key")
		a.mu.RLock()
		s := a.store
		a.mu.RUnlock()
		switch {
		case len(segments) == 3 && r.Method == "GET":
			t, e := s.Get(id, key)
			if e != nil {
				apiError(w, e)
				return
			}
			writeJSON(w, 200, t)
		case len(segments) == 3 && r.Method == "DELETE":
			if e := s.Cancel(id, key); e != nil {
				apiError(w, e)
				return
			}
			writeJSON(w, 200, map[string]bool{"ok": true})
		case len(segments) == 4 && segments[3] == "chunk" && r.Method == "PUT":
			off, e := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
			if e != nil {
				apiError(w, fault(400, "invalid_offset", "Некорректная позиция файла."))
				return
			}
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Minute))
			defer http.NewResponseController(w).SetReadDeadline(time.Time{})
			data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, ChunkSize))
			if e != nil {
				apiError(w, fault(413, "chunk_too_large", "Блок слишком большой или соединение прервано."))
				return
			}
			off, e = s.Chunk(id, key, off, data, r.Header.Get("X-Chunk-SHA256"))
			if e != nil {
				apiError(w, e)
				return
			}
			writeJSON(w, 200, map[string]int64{"offset": off})
		case len(segments) == 4 && segments[3] == "finish" && r.Method == "POST":
			var v struct {
				SHA256 string `json:"sha256"`
			}
			if !decodeJSON(w, r, &v) {
				return
			}
			t, e := s.Finish(id, key, v.SHA256)
			if e != nil {
				apiError(w, e)
				return
			}
			writeJSON(w, 200, t)
		default:
			http.NotFound(w, r)
		}
	}))
}
func (a *App) pair(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Code       string `json:"code"`
		DeviceName string `json:"deviceName"`
	}
	if !decodeJSON(w, r, &v) {
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	recent := []time.Time{}
	for _, t := range a.failures[ip] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	a.failures[ip] = recent
	if len(recent) >= 8 {
		apiError(w, fault(429, "rate_limited", "Слишком много попыток. Подождите минуту."))
		return
	}
	if a.pairCode == "" || now.After(a.pairExpires) || !safeEqual(v.Code, a.pairCode) {
		a.failures[ip] = append(recent, now)
		apiError(w, fault(403, "pair_expired", "Этот QR-код уже использован или истёк. Создайте новый на ноутбуке."))
		return
	}
	if len(a.sessions) >= 16 {
		for k, s := range a.sessions {
			if now.After(s.Expires) {
				delete(a.sessions, k)
			}
		}
		if len(a.sessions) >= 16 {
			apiError(w, fault(429, "session_limit", "Достигнут лимит подключений. Перезапустите FastikDrop на ноутбуке."))
			return
		}
	}
	token := mustSecret()
	a.sessions[token] = session{Expires: now.Add(24 * time.Hour), Seen: now}
	a.pairCode = ""
	delete(a.failures, ip)
	writeJSON(w, 200, map[string]any{"token": token, "deviceName": a.deviceName, "chunkSize": ChunkSize, "maxFileSize": MaxFileSize})
}

var trustTemplate = template.Must(template.New("trust").Parse(`<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Подключение FastikDrop</title><link rel="stylesheet" href="/styles.css"></head><body><main class="trust-guide"><h1>Первое подключение</h1><p>FastikDrop работает внутри вашей сети. Для защищённого соединения он создал локальный сертификат <strong>{{.Name}}</strong>.</p><p>Если Safari позволяет продолжить после предупреждения, проверьте сведения о реальном сертификате. При установке профиля сначала проверьте, что он содержит только сертификат FastikDrop. Текст этой HTTP-страницы не доказывает подлинность скачанного профиля.</p><ol><li>Оставьте открытой панель FastikDrop на ноутбуке: там показан доверенный SHA-256. Не используйте отпечаток с этой HTTP-страницы как подтверждение подлинности.</li><li><a href="/fastikdrop.mobileconfig">Скачать профиль сертификата</a>.</li><li>Откройте «Настройки → Основные → VPN и управление устройством», выберите загруженный профиль FastikDrop и установите его.</li><li>В «Настройках» откройте подробные сведения именно об установленном сертификате и сравните его полный SHA-256 с панелью ноутбука. Только после совпадения откройте «Основные → Об этом устройстве → Доверие сертификатам» и включите полное доверие. Если iOS не показывает отпечаток, не включайте доверие: скачайте публичный профиль из панели на ноутбуке и передайте его через отдельный доверенный канал.</li><li>Вернитесь к ноутбуку, обновите QR-код и отсканируйте его.</li></ol><p>Это добавляет доверие локальному центру сертификации этой установки. Если больше не пользуетесь программой, удалите профиль FastikDrop в «VPN и управление устройством». Не устанавливайте профиль, если отпечаток не совпал.</p><h2>Отпечаток SHA-256</h2><p class="fingerprint">{{.Fingerprint}}</p><p><a href="/certificate.cer">Скачать только публичный сертификат</a></p><p>Эта служебная страница не принимает файлы. Передача работает только по HTTPS.</p></main></body></html>`))

func (a *App) HelpHandler() http.Handler {
	return a.guard("help", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = trustTemplate.Execute(w, map[string]string{"Name": a.cert.DisplayName, "Fingerprint": a.cert.Fingerprint})
		case "/fastikdrop.mobileconfig":
			w.Header().Set("Content-Type", "application/x-apple-aspen-config")
			w.Header().Set("Content-Disposition", `attachment; filename="FastikDrop.mobileconfig"`)
			_, _ = w.Write(a.cert.MobileConfig)
		case "/certificate.cer":
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			w.Header().Set("Content-Disposition", `attachment; filename="FastikDrop-CA.pem"`)
			_, _ = w.Write(a.cert.CACertPEM)
		case "/styles.css":
			b, e := fs.ReadFile(webAssets, "web/styles.css")
			if e != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			_, _ = w.Write(b)
		default:
			http.NotFound(w, r)
		}
	}))
}
