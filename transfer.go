package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

const ChunkSize = 4 << 20
const MaxFileSize int64 = 50 << 30

type CreateRequest struct {
	Name         string `json:"name"`
	Size         int64  `json:"size"`
	LastModified int64  `json:"lastModified"`
	Mime         string `json:"mime"`
	Fingerprint  string `json:"fingerprint"`
	ResumeKey    string `json:"resumeKey"`
}
type Transfer struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	Offset      int64  `json:"offset"`
	Status      string `json:"status"`
	SHA256      string `json:"sha256,omitempty"`
	SavedName   string `json:"savedName,omitempty"`
	UpdatedAt   string `json:"updatedAt"`
	Error       string `json:"error,omitempty"`
	ChunkSize   int    `json:"chunkSize"`
	KeyHash     string `json:"-"`
	Fingerprint string `json:"-"`
}
type AppError struct {
	Status        int
	Code, Message string
	Offset        *int64
}

func (e *AppError) Error() string { return e.Message }
func fault(status int, code, message string) *AppError {
	return &AppError{Status: status, Code: code, Message: message}
}

type entry struct {
	mu sync.Mutex
	T  Transfer
}
type manifest struct {
	Transfer    Transfer `json:"transfer"`
	KeyHash     string   `json:"keyHash"`
	Fingerprint string   `json:"fingerprint"`
}
type Store struct {
	Dir       string
	staging   string
	mu        sync.RWMutex
	entries   map[string]*entry
	release   func()
	closeOnce sync.Once
}

func (s *Store) Close() {
	s.closeOnce.Do(func() {
		if s.release != nil {
			s.release()
		}
	})
}
func (s *Store) ClearPending() error {
	s.mu.RLock()
	ids := make([]string, 0, len(s.entries))
	for id := range s.entries {
		ids = append(ids, id)
	}
	s.mu.RUnlock()
	var last error
	for _, id := range ids {
		if e := s.cancel(id, "", true); e != nil {
			last = e
		}
	}
	return last
}

func sha(b []byte) string { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }
func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	return hex.EncodeToString(b), nil
}
func nowISO() string             { return time.Now().UTC().Format(time.RFC3339Nano) }
func validHash(v string) bool    { b, e := hex.DecodeString(v); return e == nil && len(b) == 32 }
func safeEqual(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func validKey(s string) bool {
	if len(s) < 32 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
func validName(n string) bool {
	if n == "" || n == "." || n == ".." || strings.TrimSpace(n) != n || strings.HasSuffix(n, ".") || strings.ContainsAny(n, "/\\:*?\"<>|") || len(utf16.Encode([]rune(n))) > 180 || strings.EqualFold(n, ".FastikDrop-incomplete") {
		return false
	}
	for _, r := range n {
		if r < 32 || r == 127 {
			return false
		}
	}
	stem := strings.ToUpper(strings.Split(n, ".")[0])
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CLOCK$", "CONIN$", "CONOUT$":
		return false
	}
	if (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && len([]rune(stem)) == 4 && strings.ContainsRune("123456789¹²³", []rune(stem)[3]) {
		return false
	}
	switch strings.ToLower(filepath.Ext(n)) {
	case ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".scr", ".msi", ".hta", ".lnk", ".url", ".reg", ".dll", ".html", ".htm":
		return false
	}
	return true
}
func NewStore(dir string) (*Store, error) {
	abs, e := filepath.Abs(dir)
	if e != nil {
		return nil, e
	}
	if e = os.MkdirAll(abs, 0700); e != nil {
		return nil, e
	}
	staging := filepath.Join(abs, ".FastikDrop-incomplete")
	if fi, e := os.Lstat(staging); e == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("staging directory is a symlink")
	}
	if e = os.MkdirAll(staging, 0700); e != nil {
		return nil, e
	}
	release, e := lockDirectory(staging)
	if e != nil {
		return nil, fmt.Errorf("эта папка уже используется другим экземпляром FastikDrop: %w", e)
	}
	ready := false
	defer func() {
		if !ready {
			release()
		}
	}()
	s := &Store{Dir: abs, staging: staging, entries: map[string]*entry{}, release: release}
	files, e := filepath.Glob(filepath.Join(staging, "*.json"))
	if e != nil {
		return nil, e
	}
	for _, p := range files {
		raw, e := os.ReadFile(p)
		if e != nil {
			return nil, e
		}
		var m manifest
		if e = json.Unmarshal(raw, &m); e != nil {
			return nil, fmt.Errorf("cannot read transfer manifest %s: %w", filepath.Base(p), e)
		}
		t := m.Transfer
		if !validHash(m.KeyHash) || !validHash(m.Fingerprint) || len(t.ID) != 32 || !validName(t.Name) || t.Size < 0 || t.Size > MaxFileSize {
			return nil, fmt.Errorf("invalid transfer manifest")
		}
		if b, e := hex.DecodeString(t.ID); e != nil || len(b) != 16 {
			return nil, fmt.Errorf("invalid transfer id")
		}
		t.KeyHash = m.KeyHash
		t.Fingerprint = m.Fingerprint
		t.ChunkSize = ChunkSize
		if t.Status != "complete" {
			fi, e := os.Lstat(s.part(t.ID))
			if e == nil {
				if !fi.Mode().IsRegular() || fi.Size() > t.Size {
					return nil, fmt.Errorf("invalid partial file")
				}
				t.Offset = fi.Size()
				t.Status = "uploading"
				t.Error = ""
			} else if os.IsNotExist(e) && t.Status == "verifying" && validName(t.SavedName) && validHash(t.SHA256) {
				sum, sz, err := fileHash(filepath.Join(abs, t.SavedName))
				if err != nil || sum != t.SHA256 || sz != t.Size {
					return nil, fmt.Errorf("cannot recover verified transfer")
				}
				t.Status = "complete"
				t.Offset = t.Size
			} else if os.IsNotExist(e) {
				t.Status = "error"
				t.Error = "Временный файл отсутствует. Отмените передачу и выберите файл заново."
				t.Offset = 0
			} else {
				return nil, e
			}
		}
		s.entries[t.ID] = &entry{T: t}
	}
	ready = true
	return s, nil
}
func (s *Store) part(id string) string { return filepath.Join(s.staging, id+".part") }
func (s *Store) persist(t Transfer) error {
	raw, e := json.Marshal(manifest{Transfer: t, KeyHash: t.KeyHash, Fingerprint: t.Fingerprint})
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(s.staging, "manifest-*.tmp")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if _, e = f.Write(raw); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return os.Rename(name, filepath.Join(s.staging, t.ID+".json"))
}
func (s *Store) Create(r CreateRequest) (Transfer, error) {
	if !validName(r.Name) {
		return Transfer{}, fault(400, "invalid_name", "Недопустимое имя или исполняемый тип файла. Переименуйте файл либо отправьте архив.")
	}
	if r.Size < 0 || r.Size > MaxFileSize {
		return Transfer{}, fault(400, "invalid_size", "Максимальный размер файла: 50 ГБ.")
	}
	if !validKey(r.ResumeKey) || !validHash(r.Fingerprint) {
		return Transfer{}, fault(400, "invalid_metadata", "Некорректные данные передачи.")
	}
	kh := sha([]byte(r.ResumeKey))
	s.mu.Lock()
	defer s.mu.Unlock()
	pending := 0
	for _, en := range s.entries {
		en.mu.Lock()
		t := en.T
		en.mu.Unlock()
		if safeEqual(t.KeyHash, kh) {
			if t.Name != r.Name || t.Size != r.Size || t.Fingerprint != r.Fingerprint {
				return Transfer{}, fault(409, "resume_mismatch", "Выбран другой файл. Начните новую передачу.")
			}
			return t, nil
		}
		if t.Status != "complete" {
			pending++
		}
	}
	if pending >= 32 {
		return Transfer{}, fault(429, "queue_full", "Слишком много незавершённых файлов. Завершите или отмените предыдущие передачи.")
	}
	id, e := randomHex(16)
	if e != nil {
		return Transfer{}, e
	}
	t := Transfer{ID: id, Name: r.Name, Size: r.Size, Status: "uploading", UpdatedAt: nowISO(), ChunkSize: ChunkSize, KeyHash: kh, Fingerprint: r.Fingerprint}
	f, e := os.OpenFile(s.part(id), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return Transfer{}, e
	}
	if e = f.Close(); e != nil {
		return Transfer{}, e
	}
	if e = s.persist(t); e != nil {
		os.Remove(s.part(id))
		return Transfer{}, e
	}
	s.entries[id] = &entry{T: t}
	return t, nil
}
func (s *Store) lookup(id, key string) (*entry, error) {
	s.mu.RLock()
	en := s.entries[id]
	s.mu.RUnlock()
	if en == nil {
		return nil, fault(404, "not_found", "Передача не найдена.")
	}
	en.mu.Lock()
	ok := safeEqual(en.T.KeyHash, sha([]byte(key)))
	en.mu.Unlock()
	if !ok {
		return nil, fault(403, "wrong_resume_key", "Нет доступа к этой передаче.")
	}
	return en, nil
}
func (s *Store) Get(id, key string) (Transfer, error) {
	en, e := s.lookup(id, key)
	if e != nil {
		return Transfer{}, e
	}
	en.mu.Lock()
	defer en.mu.Unlock()
	return en.T, nil
}
func (s *Store) Chunk(id, key string, offset int64, b []byte, sum string) (int64, error) {
	en, e := s.lookup(id, key)
	if e != nil {
		return 0, e
	}
	en.mu.Lock()
	defer en.mu.Unlock()
	t := &en.T
	if t.Status == "complete" || t.Status == "verifying" {
		return t.Offset, fault(409, "not_receiving", "Файл уже проверяется или сохранён.")
	}
	if offset < 0 || len(b) == 0 || len(b) > ChunkSize || offset+int64(len(b)) > t.Size {
		return t.Offset, fault(400, "invalid_chunk", "Некорректный размер блока.")
	}
	if !validHash(sum) || !safeEqual(sha(b), strings.ToLower(sum)) {
		return t.Offset, fault(422, "chunk_hash_mismatch", "Блок повреждён. Повторите передачу.")
	}
	f, e := os.OpenFile(s.part(id), os.O_RDWR, 0600)
	if e != nil {
		return t.Offset, e
	}
	defer f.Close()
	if offset < t.Offset && offset+int64(len(b)) <= t.Offset {
		old := make([]byte, len(b))
		if _, e = f.ReadAt(old, offset); e != nil {
			return t.Offset, e
		}
		if safeEqual(sha(old), sum) {
			return t.Offset, nil
		}
	}
	if offset != t.Offset {
		off := t.Offset
		err := fault(409, "offset_mismatch", "Возобновляем с последнего принятого блока.")
		err.Offset = &off
		return off, err
	}
	old := t.Offset
	n, e := f.WriteAt(b, offset)
	if e == nil && n != len(b) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	if e != nil {
		f.Truncate(old)
		return old, e
	}
	t.Offset += int64(len(b))
	t.UpdatedAt = nowISO()
	t.Status = "uploading"
	t.Error = ""
	if e = s.persist(*t); e != nil {
		t.Error = "Не удалось записать состояние. Повторите попытку."
		return t.Offset, e
	}
	return t.Offset, nil
}
func fileHash(path string) (string, int64, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", 0, e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.CopyBuffer(h, f, make([]byte, 1<<20))
	return hex.EncodeToString(h.Sum(nil)), n, e
}
func (s *Store) Finish(id, key, sum string) (Transfer, error) {
	en, e := s.lookup(id, key)
	if e != nil {
		return Transfer{}, e
	}
	en.mu.Lock()
	if !validHash(sum) {
		en.mu.Unlock()
		return Transfer{}, fault(400, "invalid_hash", "Неверная контрольная сумма.")
	}
	if en.T.Status == "complete" {
		t := en.T
		en.mu.Unlock()
		if !safeEqual(t.SHA256, sum) {
			return t, fault(409, "hash_mismatch", "Сохранён другой файл.")
		}
		return t, nil
	}
	if en.T.Status == "verifying" {
		en.mu.Unlock()
		return Transfer{}, fault(409, "verifying", "Проверка файла уже идёт.")
	}
	if en.T.Offset != en.T.Size {
		off := en.T.Offset
		en.mu.Unlock()
		err := fault(409, "incomplete", "Файл ещё не передан полностью.")
		err.Offset = &off
		return Transfer{}, err
	}
	en.T.Status = "verifying"
	en.T.SHA256 = sum
	en.T.UpdatedAt = nowISO()
	if e = s.persist(en.T); e != nil {
		en.T.Status = "error"
		en.mu.Unlock()
		return Transfer{}, e
	}
	en.mu.Unlock()
	actual, size, e := fileHash(s.part(id))
	en.mu.Lock()
	defer en.mu.Unlock()
	t := &en.T
	fail := func(err error) (Transfer, error) {
		t.Status = "error"
		t.Error = err.Error()
		t.UpdatedAt = nowISO()
		_ = s.persist(*t)
		return *t, err
	}
	if e != nil {
		return fail(e)
	}
	if size != t.Size || !safeEqual(actual, sum) {
		return fail(fault(422, "file_hash_mismatch", "Проверка целостности не пройдена. Отмените передачу и отправьте файл заново."))
	}
	ext := filepath.Ext(t.Name)
	base := strings.TrimSuffix(t.Name, ext)
	for i := 0; i < 10000; i++ {
		destName := t.Name
		if i > 0 {
			destName = fmt.Sprintf("%s (%d)%s", base, i, ext)
		}
		t.SavedName = destName
		if e = s.persist(*t); e != nil {
			return fail(e)
		}
		e = publishNoReplace(s.part(id), filepath.Join(s.Dir, destName))
		if errors.Is(e, os.ErrExist) {
			continue
		}
		if e != nil {
			return fail(e)
		}
		t.Status = "complete"
		t.SHA256 = actual
		t.Error = ""
		t.UpdatedAt = nowISO()
		if e = s.persist(*t); e != nil {
			return *t, e
		}
		return *t, nil
	}
	return fail(fault(409, "name_conflict", "Не удалось выбрать свободное имя файла."))
}
func (s *Store) Cancel(id, key string) error {
	return s.cancel(id, key, false)
}
func (s *Store) cancel(id, key string, admin bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	en := s.entries[id]
	if en == nil {
		return nil
	}
	en.mu.Lock()
	defer en.mu.Unlock()
	if !admin && !safeEqual(en.T.KeyHash, sha([]byte(key))) {
		return fault(403, "wrong_resume_key", "Нет доступа к этой передаче.")
	}
	if en.T.Status == "complete" {
		return nil
	}
	if en.T.Status == "verifying" {
		return fault(409, "verifying", "Дождитесь проверки файла.")
	}
	if e := os.Remove(s.part(id)); e != nil && !os.IsNotExist(e) {
		return e
	}
	if e := os.Remove(filepath.Join(s.staging, id+".json")); e != nil && !os.IsNotExist(e) {
		return e
	}
	delete(s.entries, id)
	return nil
}
func (s *Store) Snapshot() []Transfer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ts := make([]Transfer, 0, len(s.entries))
	for _, en := range s.entries {
		en.mu.Lock()
		ts = append(ts, en.T)
		en.mu.Unlock()
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i].UpdatedAt > ts[j].UpdatedAt })
	if len(ts) > 200 {
		ts = ts[:200]
	}
	return ts
}
func (s *Store) HasPending() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, en := range s.entries {
		en.mu.Lock()
		pending := en.T.Status != "complete"
		en.mu.Unlock()
		if pending {
			return true
		}
	}
	return false
}
