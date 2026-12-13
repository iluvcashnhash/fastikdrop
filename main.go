package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type config struct {
	SaveDir string `json:"saveDir"`
}

var desktopStartup bool

func discoverAddresses() ([]Address, error) {
	interfaces, e := net.Interfaces()
	if e != nil {
		return nil, e
	}
	result := []Address{}
	for _, in := range interfaces {
		if in.Flags&net.FlagUp == 0 || in.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, e := in.Addrs()
		if e != nil {
			continue
		}
		for _, ad := range addrs {
			ip, _, e := net.ParseCIDR(ad.String())
			if e != nil || ip.To4() == nil || (!ip.IsPrivate() && !ip.IsLinkLocalUnicast()) {
				continue
			}
			result = append(result, Address{IP: ip.To4().String(), Label: in.Name})
		}
	}
	score := func(ip string) int {
		if strings.HasPrefix(ip, "192.168.") {
			return 0
		}
		if strings.HasPrefix(ip, "10.") {
			return 1
		}
		if strings.HasPrefix(ip, "172.") {
			return 2
		}
		return 3
	}
	sort.SliceStable(result, func(i, j int) bool { return score(result[i].IP) < score(result[j].IP) })
	return result, nil
}
func saveConfig(dir, out string) error {
	b, e := json.MarshalIndent(config{SaveDir: out}, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, "config-*.tmp")
	if e != nil {
		return e
	}
	p := f.Name()
	defer os.Remove(p)
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return os.Rename(p, filepath.Join(dir, "config.json"))
}
func listenPort(host string, port int, allowNext bool) (net.Listener, int, error) {
	attempts := 1
	if allowNext && port != 0 {
		attempts = 20
	}
	var last error
	for i := 0; i < attempts; i++ {
		ln, e := net.Listen("tcp4", net.JoinHostPort(host, strconv.Itoa(port+i)))
		if e == nil {
			return ln, ln.Addr().(*net.TCPAddr).Port, nil
		}
		last = e
	}
	return nil, 0, last
}
func run() error {
	defaultData, defaultSave, e := defaultPaths()
	if e != nil {
		return e
	}
	outFlag := flag.String("dir", "", "Destination folder (default: Downloads/FastikDrop)")
	dataFlag := flag.String("data-dir", defaultData, "Settings and local certificate directory")
	phoneFlag := flag.Int("port", 53317, "HTTPS receiving port (0: choose free port)")
	helpFlag := flag.Int("help-port", 53318, "Public certificate help port (0: choose free port)")
	adminFlag := flag.Int("admin-port", 0, "Loopback dashboard port (0: choose free port)")
	bindFlag := flag.String("bind", "0.0.0.0", "IPv4 listen address for receiving (private LAN or 0.0.0.0)")
	nameFlag := flag.String("name", "Ноутбук Алисы", "Name shown on the phone")
	noBrowser := flag.Bool("no-browser", false, "Do not open dashboard automatically")
	desktop := flag.Bool("desktop", false, "Enable macOS application launch and dashboard reopening")
	versionFlag := flag.Bool("version", false, "Print version and exit")
	flag.Parse()
	desktopStartup = *desktop && !*noBrowser
	if *versionFlag {
		fmt.Println("FastikDrop " + Version)
		return nil
	}
	if *phoneFlag < 0 || *phoneFlag > 65535 || *helpFlag < 0 || *helpFlag > 65535 || *adminFlag < 0 || *adminFlag > 65535 {
		return fmt.Errorf("port must be between 0 and 65535")
	}
	if e = os.MkdirAll(*dataFlag, 0700); e != nil {
		return e
	}
	releaseData, e := lockDirectory(*dataFlag)
	if e != nil {
		if desktopStartup {
			if address, probeErr := liveDashboard(*dataFlag); probeErr == nil {
				if openErr := openBrowser(address); openErr != nil {
					return fmt.Errorf("could not reopen the existing dashboard: %w", openErr)
				}
				return nil
			}
		}
		return fmt.Errorf("FastikDrop уже запущен. Откройте существующее окно программы: %w", e)
	}
	defer releaseData()
	output := defaultSave
	if b, e := os.ReadFile(filepath.Join(*dataFlag, "config.json")); e == nil {
		var c config
		if e = json.Unmarshal(b, &c); e != nil {
			return fmt.Errorf("invalid settings file: %w", e)
		}
		if c.SaveDir != "" {
			output = c.SaveDir
		}
	}
	if *outFlag != "" {
		output = *outFlag
	}
	store, e := NewStore(output)
	if e != nil {
		return e
	}
	defer store.Close()
	if e = saveConfig(*dataFlag, store.Dir); e != nil {
		return e
	}
	bind := net.ParseIP(*bindFlag)
	if bind == nil || bind.To4() == nil || (!bind.IsUnspecified() && !bind.IsPrivate() && !bind.IsLoopback() && !bind.IsLinkLocalUnicast()) {
		return fmt.Errorf("bind must be a local/private IPv4 address")
	}
	var addrs []Address
	if bind.IsLoopback() {
		addrs = []Address{{IP: bind.String(), Label: "Local test"}}
	} else {
		addrs, e = discoverAddresses()
		if e != nil {
			return e
		}
	}
	if !bind.IsUnspecified() {
		matched := []Address{}
		for _, a := range addrs {
			if a.IP == bind.String() {
				matched = append(matched, a)
			}
		}
		if bind.IsLoopback() {
			matched = []Address{{IP: bind.String(), Label: "Local test"}}
		}
		if len(matched) == 0 {
			return fmt.Errorf("bind address is not assigned to a local interface")
		}
		addrs = matched
	}
	if len(addrs) == 0 {
		return fmt.Errorf("no local IPv4 address: connect laptop to Wi-Fi and start again")
	}
	ips := []net.IP{}
	for _, a := range addrs {
		ips = append(ips, net.ParseIP(a.IP))
	}
	cert, e := LoadCertificate(*dataFlag, ips)
	if e != nil {
		return e
	}
	phoneLN, phonePort, e := listenPort(*bindFlag, *phoneFlag, *phoneFlag == 53317)
	if e != nil {
		return e
	}
	defer phoneLN.Close()
	helpLN, helpPort, e := listenPort(*bindFlag, *helpFlag, *helpFlag == 53318)
	if e != nil {
		return e
	}
	defer helpLN.Close()
	adminLN, _, e := listenPort("127.0.0.1", *adminFlag, false)
	if e != nil {
		return e
	}
	defer adminLN.Close()
	app := NewApp(store, *nameFlag, cert, addrs, phonePort, helpPort, adminLN.Addr().String())
	defer func() { app.mu.RLock(); app.store.Close(); app.mu.RUnlock() }()
	app.onSettings = func(d string) error { return saveConfig(*dataFlag, d) }
	stop := make(chan struct{})
	var stopOnce sync.Once
	app.onStop = func() { stopOnce.Do(func() { close(stop) }) }
	newServer := func(h http.Handler) *http.Server {
		return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(ioDiscardTLS{}, "", 0)}
	}
	phoneServer := newServer(app.PhoneHandler())
	adminServer := newServer(app.AdminHandler())
	helpServer := newServer(app.HelpHandler())
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert.TLS}, MinVersion: tls.VersionTLS12}
	errorsCh := make(chan error, 3)
	serve := func(server *http.Server, ln net.Listener) {
		if e := server.Serve(ln); e != nil && !errors.Is(e, http.ErrServerClosed) {
			errorsCh <- e
		}
	}
	go serve(phoneServer, tls.NewListener(phoneLN, tlsConfig))
	go serve(adminServer, adminLN)
	go serve(helpServer, helpLN)
	adminURL := "http://" + adminLN.Addr().String() + "/#admin=" + app.adminToken
	if *desktop {
		if e = writeDashboard(*dataFlag, adminURL); e != nil {
			return fmt.Errorf("could not save the private dashboard handoff: %w", e)
		}
		defer os.Remove(filepath.Join(*dataFlag, "dashboard.json"))
	}
	fmt.Printf("\nFastikDrop %s\nReceiving folder: %s\n\nDashboard: %s\n\nKeep this window open. Ctrl+C or closing it stops receiving.\n", Version, store.Dir, adminURL)
	if !*noBrowser {
		if e = openBrowser(adminURL); e != nil {
			if *desktop {
				return fmt.Errorf("could not open the desktop dashboard: %w", e)
			}
			log.Printf("Open the Dashboard link above: %v", e)
		}
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	defer signal.Stop(signals)
	var result error
	select {
	case <-signals:
	case <-stop:
	case result = <-errorsCh:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, s := range []*http.Server{adminServer, phoneServer, helpServer} {
		wg.Add(1)
		go func(s *http.Server) { defer wg.Done(); _ = s.Shutdown(ctx) }(s)
	}
	wg.Wait()
	return result
}

// Initial untrusted-certificate handshakes are expected during pairing; do not log request capabilities.
type ioDiscardTLS struct{}

func (ioDiscardTLS) Write(p []byte) (int, error) {
	if !strings.Contains(string(p), "TLS handshake error") {
		log.Print(strings.TrimSpace(string(p)))
	}
	return len(p), nil
}
func main() {
	if e := run(); e != nil {
		log.Printf("FastikDrop: %v", e)
		if desktopStartup {
			_ = showDesktopError("Не удалось запустить FastikDrop. Проверьте подключение к Wi-Fi и доступ к папке для файлов. Если программа уже запущена, откройте её панель в браузере или завершите процесс FastikDrop-engine в «Мониторинге системы» и запустите приложение снова.")
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "\nCould not start. Check Wi-Fi and folder permissions. Press Enter to close.")
		if fi, _ := os.Stdin.Stat(); fi != nil && fi.Mode()&os.ModeCharDevice != 0 {
			var line string
			fmt.Scanln(&line)
		}
		os.Exit(1)
	}
}
