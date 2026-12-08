package main

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
)

type Config struct {
	ScanPaths             []string          `json:"scan_paths"`
	ExcludePaths          []string          `json:"exclude_paths"`
	MaxDepth              int               `json:"max_depth"`
	ScanOSPackages        bool              `json:"scan_os_packages"`
	ScanInstalledSoftware bool              `json:"scan_installed_software"`
	ScanGoBinaries        bool              `json:"scan_go_binaries"`
	IntervalMinutes       int               `json:"interval_minutes"`
	VulnCacheHours        int               `json:"vuln_cache_hours"`
	NVDAPIKey             string            `json:"nvd_api_key"`
	MinSeverity           string            `json:"min_severity"`
	NotifyMinSeverity     string            `json:"notify_min_severity"`
	WebhookURL            string            `json:"webhook_url"`
	ServerURL             string            `json:"server_url"`
	ServerToken           string            `json:"server_token"`
	ServerCAFile          string            `json:"server_ca_file"`
	Proxy                 string            `json:"proxy"`
	ExcludeSoftware       []string          `json:"exclude_software"`
	CPEOverrides          map[string]string `json:"cpe_overrides"`
	DataDir               string            `json:"data_dir"`
	ReportDir             string            `json:"report_dir"`
	KeepReports           int               `json:"keep_reports"`
	Workers               int               `json:"workers"`

	excludeRe []*regexp.Regexp
}

func defaultDataDir() string {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "CVEfinder")
	}
	return "/var/lib/cvefinder"
}

func defaultConfigPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(defaultDataDir(), "config.json")
	}
	return "/etc/cvefinder/config.json"
}

func defaultConfig() *Config {
	c := &Config{
		MaxDepth: 12, ScanOSPackages: true, ScanInstalledSoftware: true, ScanGoBinaries: true,
		IntervalMinutes: 360, VulnCacheHours: 12, NotifyMinSeverity: "HIGH", KeepReports: 30,
		Workers: 8, CPEOverrides: map[string]string{},
		ExcludeSoftware: []string{`(?i)^(Security )?Update for `, `(?i)\bKB\d{6,}\b`, `(?i)language pack`},
	}
	if runtime.GOOS == "windows" {
		pf, pf86 := os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")
		for _, p := range []string{pf, pf86, `C:\inetpub`} {
			if p != "" {
				c.ScanPaths = append(c.ScanPaths, p)
			}
		}
		c.ExcludePaths = []string{filepath.Join(pf, "WindowsApps"), filepath.Join(pf, "Windows Defender")}
	} else {
		c.ScanPaths = []string{"/opt", "/srv", "/var/www", "/usr/local"}
		c.ExcludePaths = []string{"/proc", "/sys", "/dev", "/run"}
	}
	return c
}

// loadConfig beolvassa a konfigurációt; ha nincs és writeDefault, létrehozza az alapértelmezettet.
func loadConfig(path string, writeDefault bool) (*Config, error) {
	c := defaultConfig()
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if writeDefault {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return nil, err
			}
			out, _ := json.MarshalIndent(c, "", "  ")
			if err := os.WriteFile(path, out, 0o600); err != nil {
				return nil, err
			}
		}
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, c); err != nil {
			return nil, err
		}
	}
	if k := os.Getenv("CVEFINDER_NVD_API_KEY"); k != "" {
		c.NVDAPIKey = k
	}
	if c.DataDir == "" {
		c.DataDir = defaultDataDir()
	}
	if err := os.MkdirAll(c.DataDir, 0o750); err != nil || !writable(c.DataDir) {
		// nem rendszergazdai futtatás: felhasználói cache könyvtár
		ud, _ := os.UserCacheDir()
		c.DataDir = filepath.Join(ud, "cvefinder")
		_ = os.MkdirAll(c.DataDir, 0o750)
		if c.ReportDir == "" || !writable(filepath.Dir(c.ReportDir)) {
			c.ReportDir = ""
		}
	}
	if c.ReportDir == "" {
		c.ReportDir = filepath.Join(c.DataDir, "reports")
	}
	if c.MaxDepth <= 0 {
		c.MaxDepth = 12
	}
	if c.IntervalMinutes < 10 {
		c.IntervalMinutes = 10
	}
	if c.VulnCacheHours <= 0 {
		c.VulnCacheHours = 12
	}
	if c.Workers <= 0 {
		c.Workers = 8
	}
	for _, p := range c.ExcludeSoftware {
		if re, err := regexp.Compile(p); err == nil {
			c.excludeRe = append(c.excludeRe, re)
		} else {
			slog.Warn("hibás exclude_software minta", "minta", p, "err", err)
		}
	}
	if c.Proxy != "" {
		if pu, err := url.Parse(c.Proxy); err == nil {
			httpClient.Transport = &http.Transport{Proxy: http.ProxyURL(pu), ForceAttemptHTTP2: true}
		}
	}
	return c, nil
}

func saveConfig(path string, c *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	out, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o600)
}

func (c *Config) softwareExcluded(name string) bool {
	for _, re := range c.excludeRe {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

func writable(dir string) bool {
	f, err := os.CreateTemp(dir, ".wtest*")
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(f.Name())
	return true
}

func setupLogging(dir, file string, toFile bool) {
	var w io.Writer = os.Stderr
	if toFile {
		p := filepath.Join(dir, file)
		if fi, err := os.Stat(p); err == nil && fi.Size() > 10<<20 {
			_ = os.Rename(p, p+".1")
		}
		if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640); err == nil {
			w = io.MultiWriter(os.Stderr, f)
		}
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})))
}
