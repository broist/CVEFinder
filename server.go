package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------- konfiguráció ----------

type ServerConfig struct {
	Listen            string `json:"listen"`
	TLSCert           string `json:"tls_cert"`
	TLSKey            string `json:"tls_key"`
	SelfSigned        bool   `json:"self_signed"`
	AgentToken        string `json:"agent_token"`
	DashboardUser     string `json:"dashboard_user"`
	DashboardPassword string `json:"dashboard_password"`
	DataDir           string `json:"data_dir"`
	StaleHours        int    `json:"stale_hours"`
	MaxReportMB       int    `json:"max_report_mb"`
}

func defaultServerConfigPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(defaultDataDir(), "server.json")
	}
	return "/etc/cvefinder/server.json"
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// loadServerConfig: hiányzó titkokat (agent token, dashboard jelszó) generál és visszaírja.
func loadServerConfig(path string) (*ServerConfig, bool, error) {
	c := &ServerConfig{Listen: ":8443", SelfSigned: true, DashboardUser: "admin", StaleHours: 26, MaxReportMB: 64,
		DataDir: filepath.Join(defaultDataDir(), "server")}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	if err == nil {
		if err := json.Unmarshal(b, c); err != nil {
			return nil, false, err
		}
	}
	changed := err != nil
	if c.AgentToken == "" {
		c.AgentToken, changed = randHex(24), true
	}
	if c.DashboardPassword == "" {
		c.DashboardPassword, changed = randHex(12), true
	}
	if changed {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, false, err
		}
		out, _ := json.MarshalIndent(c, "", "  ")
		if err := os.WriteFile(path, out, 0o600); err != nil {
			return nil, false, err
		}
	}
	if c.StaleHours <= 0 {
		c.StaleHours = 26
	}
	if c.MaxReportMB <= 0 {
		c.MaxReportMB = 64
	}
	return c, changed, os.MkdirAll(filepath.Join(c.DataDir, "hosts"), 0o750)
}

// ---------- tároló ----------

type hostEntry struct {
	ID, Host, OS, Agent string
	LastSeen, Started   time.Time
	Counts              map[string]int
	KEV, New, Comps     int
	Findings            []*Finding
	Errors              []string
}

type store struct {
	mu    sync.RWMutex
	dir   string
	hosts map[string]*hostEntry
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func openStore(dir string) *store {
	s := &store{dir: filepath.Join(dir, "hosts"), hosts: map[string]*hostEntry{}}
	files, _ := filepath.Glob(filepath.Join(s.dir, "*.json.gz"))
	for _, f := range files {
		rep, err := readReportFile(f)
		if err != nil {
			slog.Warn("riport betöltése sikertelen", "fájl", f, "err", err)
			continue
		}
		fi, _ := os.Stat(f)
		s.hosts[rep.AgentID] = entryFrom(rep, fi.ModTime())
	}
	slog.Info("tároló betöltve", "gépek", len(s.hosts))
	return s
}

func readReportFile(p string) (*Report, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	var rep Report
	return &rep, json.NewDecoder(zr).Decode(&rep)
}

func entryFrom(r *Report, seen time.Time) *hostEntry {
	return &hostEntry{ID: r.AgentID, Host: r.Host, OS: r.OS, Agent: r.Agent, LastSeen: seen, Started: r.Started,
		Counts: r.Counts, KEV: r.KEVCount, New: r.NewCount, Comps: len(r.Components), Findings: r.Findings, Errors: r.Errors}
}

func (s *store) put(rep *Report, raw []byte) error {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	p := filepath.Join(s.dir, rep.AgentID+".json.gz")
	if err := os.WriteFile(p+".tmp", buf.Bytes(), 0o640); err != nil {
		return err
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		return err
	}
	// a komponenslistát nem tartjuk memóriában, csak a darabszámot
	e := entryFrom(rep, time.Now())
	s.mu.Lock()
	s.hosts[rep.AgentID] = e
	s.mu.Unlock()
	return nil
}

func (s *store) remove(id string) {
	s.mu.Lock()
	delete(s.hosts, id)
	s.mu.Unlock()
	_ = os.Remove(filepath.Join(s.dir, id+".json.gz"))
}

func (s *store) list() []*hostEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*hostEntry, 0, len(s.hosts))
	for _, h := range s.hosts {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.KEV > 0) != (b.KEV > 0) {
			return a.KEV > 0
		}
		if a.Counts["CRITICAL"] != b.Counts["CRITICAL"] {
			return a.Counts["CRITICAL"] > b.Counts["CRITICAL"]
		}
		if a.Counts["HIGH"] != b.Counts["HIGH"] {
			return a.Counts["HIGH"] > b.Counts["HIGH"]
		}
		return strings.ToLower(a.Host) < strings.ToLower(b.Host)
	})
	return out
}

// ---------- flotta-szintű aggregálás ----------

type fleetVuln struct {
	ID, Severity, Summary string
	CVEs                  []string
	Score                 float64
	KEV, Fixable          bool
	Hosts                 []string
	Comps                 []string
	hostSet, compSet      map[string]bool
}

type fleetHit struct {
	HostID, Host string
	F            *Finding
}

func aggregate(hosts []*hostEntry) []*fleetVuln {
	m := map[string]*fleetVuln{}
	for _, h := range hosts {
		for _, f := range h.Findings {
			v := m[f.ID]
			if v == nil {
				v = &fleetVuln{ID: f.ID, Severity: f.Severity, Summary: f.Summary, CVEs: f.CVEs, Score: f.Score,
					hostSet: map[string]bool{}, compSet: map[string]bool{}}
				m[f.ID] = v
			}
			v.KEV = v.KEV || f.KEV
			v.Fixable = v.Fixable || f.FixedIn != ""
			if !v.hostSet[h.Host] {
				v.hostSet[h.Host] = true
				v.Hosts = append(v.Hosts, h.Host)
			}
			c := f.Component.Name + " " + f.Component.Version
			if !v.compSet[c] {
				v.compSet[c] = true
				v.Comps = append(v.Comps, c)
			}
		}
	}
	out := make([]*fleetVuln, 0, len(m))
	for _, v := range m {
		sort.Strings(v.Hosts)
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if ra, rb := sevRank(a.Severity), sevRank(b.Severity); ra != rb {
			return ra > rb
		}
		if len(a.Hosts) != len(b.Hosts) {
			return len(a.Hosts) > len(b.Hosts)
		}
		return a.ID < b.ID
	})
	return out
}

// ---------- HTTP ----------

type server struct {
	cfg   *ServerConfig
	st    *store
	srv   *http.Server
	stale time.Duration
}

func newServer(cfg *ServerConfig) *server {
	s := &server{cfg: cfg, st: openStore(cfg.DataDir), stale: time.Duration(cfg.StaleHours) * time.Hour}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/report", s.handleReport)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /{$}", s.auth(s.handleIndex))
	mux.HandleFunc("GET /host/{id}", s.auth(s.handleHost))
	mux.HandleFunc("GET /host/{id}/json", s.auth(s.handleHostJSON))
	mux.HandleFunc("POST /host/{id}/delete", s.auth(s.handleDelete))
	mux.HandleFunc("GET /vuln", s.auth(s.handleVuln))
	mux.HandleFunc("GET /api/v1/hosts", s.auth(s.handleHostsAPI))
	s.srv = &http.Server{Addr: cfg.Listen, Handler: secHeaders(mux), ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout: 5 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute}
	return s
}

func secHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

func eq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || !eq(u, s.cfg.DashboardUser) || !eq(p, s.cfg.DashboardPassword) {
			w.Header().Set("WWW-Authenticate", `Basic realm="CVEfinder", charset="UTF-8"`)
			http.Error(w, "Hitelesítés szükséges", http.StatusUnauthorized)
			return
		}
		h(w, r)
	}
}

func (s *server) handleReport(w http.ResponseWriter, r *http.Request) {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !eq(tok, s.cfg.AgentToken) {
		http.Error(w, "érvénytelen token", http.StatusUnauthorized)
		return
	}
	limit := int64(s.cfg.MaxReportMB) << 20
	var body io.Reader = http.MaxBytesReader(w, r.Body, limit)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(body)
		if err != nil {
			http.Error(w, "hibás gzip", http.StatusBadRequest)
			return
		}
		body = zr
	}
	raw, err := io.ReadAll(io.LimitReader(body, limit*4))
	if err != nil {
		http.Error(w, "olvasási hiba: "+err.Error(), http.StatusBadRequest)
		return
	}
	var rep Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		http.Error(w, "hibás JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !idRe.MatchString(rep.AgentID) {
		http.Error(w, "hiányzó vagy hibás agent_id", http.StatusBadRequest)
		return
	}
	for _, f := range rep.Findings {
		if f.Component == nil {
			f.Component = &Component{}
		}
	}
	if err := s.st.put(&rep, raw); err != nil {
		slog.Error("riport mentése sikertelen", "err", err)
		http.Error(w, "mentési hiba", http.StatusInternalServerError)
		return
	}
	slog.Info("riport fogadva", "gép", rep.Host, "agent", rep.AgentID, "találatok", len(rep.Findings), "kev", rep.KEVCount, "from", r.RemoteAddr)
	w.WriteHeader(http.StatusNoContent)
}

type indexData struct {
	Hosts                               []*hostEntry
	Vulns                               []*fleetVuln
	Now                                 time.Time
	Stale                               time.Duration
	StaleCount, KEVHosts, Crit, Total   int
	VulnTotal, KEVVulns, ShownVulnLimit int
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	hosts := s.st.list()
	d := indexData{Hosts: hosts, Now: time.Now(), Stale: s.stale, ShownVulnLimit: 500}
	for _, h := range hosts {
		if d.Now.Sub(h.LastSeen) > s.stale {
			d.StaleCount++
		}
		if h.KEV > 0 {
			d.KEVHosts++
		}
		d.Crit += h.Counts["CRITICAL"]
		d.Total += len(h.Findings)
	}
	all := aggregate(hosts)
	d.VulnTotal = len(all)
	for _, v := range all {
		if v.KEV {
			d.KEVVulns++
		}
	}
	if len(all) > d.ShownVulnLimit {
		all = all[:d.ShownVulnLimit]
	}
	d.Vulns = all
	render(w, dashTpl, d)
}

func (s *server) hostReport(id string) (*Report, error) {
	if !idRe.MatchString(id) {
		return nil, errNotFound
	}
	return readReportFile(filepath.Join(s.st.dir, id+".json.gz"))
}

func (s *server) handleHost(w http.ResponseWriter, r *http.Request) {
	rep, err := s.hostReport(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	rep.BackURL = "/"
	render(w, htmlTpl, rep)
}

func (s *server) handleHostJSON(w http.ResponseWriter, r *http.Request) {
	rep, err := s.hostReport(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rep)
}

func (s *server) handleDelete(w http.ResponseWriter, r *http.Request) {
	// CSRF védelem: csak saját oldalról érkező űrlap
	if o := r.Header.Get("Origin"); o != "" {
		if u, err := url.Parse(o); err != nil || u.Host != r.Host {
			http.Error(w, "tiltott", http.StatusForbidden)
			return
		}
	}
	id := r.PathValue("id")
	if idRe.MatchString(id) {
		s.st.remove(id)
		slog.Info("gép törölve a dashboardról", "agent", id)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

type vulnData struct {
	ID   string
	V    *fleetVuln
	Hits []fleetHit
}

func (s *server) handleVuln(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	d := vulnData{ID: id}
	hosts := s.st.list()
	for _, h := range hosts {
		for _, f := range h.Findings {
			if f.ID == id {
				d.Hits = append(d.Hits, fleetHit{h.ID, h.Host, f})
			}
		}
	}
	if len(d.Hits) == 0 {
		http.NotFound(w, r)
		return
	}
	for _, v := range aggregate(hosts) {
		if v.ID == id {
			d.V = v
		}
	}
	render(w, vulnTpl, d)
}

func (s *server) handleHostsAPI(w http.ResponseWriter, r *http.Request) {
	type row struct {
		ID       string         `json:"agent_id"`
		Host     string         `json:"host"`
		OS       string         `json:"os"`
		LastSeen time.Time      `json:"last_seen"`
		Stale    bool           `json:"stale"`
		Counts   map[string]int `json:"counts"`
		KEV      int            `json:"kev"`
		Findings int            `json:"findings"`
	}
	var out []row
	for _, h := range s.st.list() {
		out = append(out, row{h.ID, h.Host, h.OS, h.LastSeen, time.Since(h.LastSeen) > s.stale, h.Counts, h.KEV, len(h.Findings)})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

type templ interface {
	Execute(io.Writer, any) error
}

func render(w http.ResponseWriter, t templ, data any) {
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		slog.Error("sablon hiba", "err", err)
		http.Error(w, "belső hiba", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

// start elindítja a szervert (TLS: megadott tanúsítvány, vagy automatikusan generált önaláírt).
func (s *server) start() error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	cert, key := s.cfg.TLSCert, s.cfg.TLSKey
	if cert == "" && s.cfg.SelfSigned {
		cert, key = filepath.Join(s.cfg.DataDir, "cert.pem"), filepath.Join(s.cfg.DataDir, "key.pem")
		if _, err := os.Stat(cert); err != nil {
			if err := genSelfSigned(cert, key); err != nil {
				ln.Close()
				return fmt.Errorf("önaláírt tanúsítvány: %w", err)
			}
			slog.Info("önaláírt tanúsítvány létrehozva – az agenteknek add meg: -ca", "cert", cert)
		}
	}
	go func() {
		var err error
		if cert != "" {
			s.srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			slog.Info("CVEfinder szerver fut", "cím", "https://"+s.cfg.Listen)
			err = s.srv.ServeTLS(ln, cert, key)
		} else {
			slog.Warn("CVEfinder szerver TLS NÉLKÜL fut – csak reverse proxy mögött használd", "cím", s.cfg.Listen)
			err = s.srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("szerver hiba", "err", err)
		}
	}()
	return nil
}

func (s *server) stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = s.srv.Shutdown(ctx)
}

func genSelfSigned(certPath, keyPath string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	tpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes([]byte(randHex(8))),
		Subject:      pkix.Name{CommonName: host, Organization: []string{"CVEfinder"}},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true, BasicConstraintsValid: true,
		DNSNames:     []string{host, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				tpl.IPAddresses = append(tpl.IPAddresses, n.IP)
			}
		}
	}
	if cn, err := net.LookupCNAME(host); err == nil && cn != "" {
		tpl.DNSNames = append(tpl.DNSNames, strings.TrimSuffix(cn, "."))
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}
