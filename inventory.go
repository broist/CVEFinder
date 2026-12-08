package main

import (
	"context"
	"slices"
	"sort"
	"strings"
	"sync"
)

const maxLocations = 50

type Inventory struct {
	mu sync.Mutex
	m  map[string]*Component
}

func newInventory() *Inventory { return &Inventory{m: map[string]*Component{}} }

func (inv *Inventory) Add(c Component, loc string) {
	c.Name = strings.TrimSpace(c.Name)
	c.Version = strings.TrimSpace(c.Version)
	if c.Name == "" || c.Version == "" {
		return
	}
	k := c.Key()
	inv.mu.Lock()
	defer inv.mu.Unlock()
	if e, ok := inv.m[k]; ok {
		if loc != "" && len(e.Locations) < maxLocations && !slices.Contains(e.Locations, loc) {
			e.Locations = append(e.Locations, loc)
		}
		return
	}
	if loc != "" {
		c.Locations = []string{loc}
	}
	inv.m[k] = &c
}

func (inv *Inventory) List() []*Component {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	out := make([]*Component, 0, len(inv.m))
	for _, c := range inv.m {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
	return out
}

// collectInventory párhuzamosan gyűjti az OS/szoftver leltárt és a megadott könyvtárak komponenseit.
func collectInventory(ctx context.Context, cfg *Config) *Inventory {
	inv := newInventory()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); collectSystem(ctx, cfg, inv) }()
	for _, p := range cfg.ScanPaths {
		wg.Add(1)
		go func(p string) { defer wg.Done(); scanPath(ctx, cfg, p, inv) }(p)
	}
	wg.Wait()
	return inv
}
