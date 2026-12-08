package main

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Cache: lokális állapot, hogy a ciklusok csak a változásokat kérjék le a hálózatról.
type Cache struct {
	mu         sync.Mutex
	path       string
	OSV        map[string]*OSVRecord  `json:"osv"`
	CPEMap     map[string]*CPEMapping `json:"cpe_map"`
	NVD        map[string]*NVDProduct `json:"nvd"`
	KEV        map[string]bool        `json:"kev"`
	KEVFetched time.Time              `json:"kev_fetched"`
	Seen       map[string]time.Time   `json:"seen"`
}

type OSVRecord struct {
	ID        string        `json:"id"`
	Summary   string        `json:"summary"`
	Aliases   []string      `json:"aliases,omitempty"`
	Modified  time.Time     `json:"modified"`
	Published string        `json:"published,omitempty"`
	Severity  string        `json:"severity"`
	Score     float64       `json:"score,omitempty"`
	Vector    string        `json:"vector,omitempty"`
	Affected  []OSVAffected `json:"affected,omitempty"`
	Refs      []Link        `json:"refs,omitempty"`
}

type OSVAffected struct {
	Ecosystem string   `json:"e"`
	Name      string   `json:"n"`
	Fixed     []string `json:"f,omitempty"`
}

type CPEMapping struct {
	VP      string    `json:"vp"` // "a:vendor:product" vagy "" (nincs találat)
	Checked time.Time `json:"checked"`
}

type NVDProduct struct {
	Fetched time.Time          `json:"fetched"`
	CVEs    map[string]*NVDCve `json:"cves"`
}

type NVDCve struct {
	ID        string        `json:"id"`
	Desc      string        `json:"desc"`
	Severity  string        `json:"sev"`
	Score     float64       `json:"score,omitempty"`
	Vector    string        `json:"vec,omitempty"`
	Published string        `json:"pub,omitempty"`
	Refs      []Link        `json:"refs,omitempty"`
	Matches   []nvdCPEMatch `json:"m"`
}

func loadCache(cfg *Config) *Cache {
	c := &Cache{path: filepath.Join(cfg.DataDir, "cache.json")}
	if b, err := os.ReadFile(c.path); err == nil {
		if err := json.Unmarshal(b, c); err != nil {
			slog.Warn("sérült cache, újraépítés", "err", err)
		}
	}
	if c.OSV == nil {
		c.OSV = map[string]*OSVRecord{}
	}
	if c.CPEMap == nil {
		c.CPEMap = map[string]*CPEMapping{}
	}
	if c.NVD == nil {
		c.NVD = map[string]*NVDProduct{}
	}
	if c.KEV == nil {
		c.KEV = map[string]bool{}
	}
	if c.Seen == nil {
		c.Seen = map[string]time.Time{}
	}
	return c
}

func (c *Cache) Save() error {
	c.mu.Lock()
	b, err := json.Marshal(c)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}

func (c *Cache) getOSV(id string) *OSVRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.OSV[id]
}

func (c *Cache) putOSV(r *OSVRecord) {
	c.mu.Lock()
	c.OSV[r.ID] = r
	c.mu.Unlock()
}

func (c *Cache) pruneOSV(keep map[string]bool) {
	c.mu.Lock()
	for id := range c.OSV {
		if !keep[id] {
			delete(c.OSV, id)
		}
	}
	c.mu.Unlock()
}
