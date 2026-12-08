package main

import (
	"strings"
	"time"
)

// Component egy telepített/használt szoftverkomponens (OS csomag, alkalmazás, könyvtár).
type Component struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Ecosystem string   `json:"ecosystem,omitempty"` // OSV ökoszisztéma; üres = CPE/NVD alapú egyeztetés
	Vendor    string   `json:"vendor,omitempty"`
	Kind      string   `json:"kind"`          // os, os-package, software, library
	CPE       string   `json:"cpe,omitempty"` // előre ismert "part:vendor:product" (pl. Windows)
	Locations []string `json:"locations,omitempty"`
}

func (c *Component) Key() string {
	return strings.ToLower(c.Ecosystem + "|" + c.Name + "|" + c.Version)
}

type Link struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// Finding egy komponensre vonatkozó sérülékenység-találat.
type Finding struct {
	Component   *Component `json:"component"`
	ID          string     `json:"id"`
	CVEs        []string   `json:"cves,omitempty"`
	Summary     string     `json:"summary"`
	Severity    string     `json:"severity"`
	Score       float64    `json:"score,omitempty"`
	Vector      string     `json:"vector,omitempty"`
	Published   string     `json:"published,omitempty"`
	FixedIn     string     `json:"fixed_in,omitempty"`
	KEV         bool       `json:"kev"`
	Remediation string     `json:"remediation,omitempty"`
	PatchLinks  []Link     `json:"patch_links,omitempty"`
	Source      string     `json:"source"`
	New         bool       `json:"new"`
	FirstSeen   time.Time  `json:"first_seen"`
	idents      []string
}

func (f *Finding) Key() string { return f.Component.Key() + "|" + f.ID }

var sevOrder = map[string]int{"UNKNOWN": 0, "NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

func sevRank(s string) int { return sevOrder[strings.ToUpper(strings.TrimSpace(s))] }

func scoreToSev(s float64) string {
	switch {
	case s <= 0:
		return "UNKNOWN"
	case s < 4:
		return "LOW"
	case s < 7:
		return "MEDIUM"
	case s < 9:
		return "HIGH"
	}
	return "CRITICAL"
}

func normSev(s string) string {
	s = strings.ToUpper(strings.TrimFunc(strings.TrimSpace(s), func(r rune) bool { return r == '*' || r == '.' }))
	switch s {
	case "MODERATE":
		return "MEDIUM"
	case "IMPORTANT":
		return "HIGH"
	case "NEGLIGIBLE", "UNIMPORTANT":
		return "LOW"
	}
	if _, ok := sevOrder[s]; ok && s != "NONE" {
		return s
	}
	return "UNKNOWN"
}
