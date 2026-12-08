//go:build windows

package main

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

func setLowPriority() {
	_ = windows.SetPriorityClass(windows.CurrentProcess(), windows.BELOW_NORMAL_PRIORITY_CLASS)
}

type winVer struct {
	product, display, installType, edition string
	build                                  int
	ubr                                    uint64
}

func readWinVer() (winVer, error) {
	var w winVer
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return w, err
	}
	defer k.Close()
	w.product, _, _ = k.GetStringValue("ProductName")
	w.display, _, _ = k.GetStringValue("DisplayVersion")
	if w.display == "" {
		w.display, _, _ = k.GetStringValue("ReleaseId")
	}
	w.installType, _, _ = k.GetStringValue("InstallationType")
	w.edition, _, _ = k.GetStringValue("EditionID")
	b, _, _ := k.GetStringValue("CurrentBuild")
	w.build, _ = strconv.Atoi(b)
	w.ubr, _, _ = k.GetIntegerValue("UBR")
	return w, nil
}

func systemInfo() string {
	w, err := readWinVer()
	if err != nil {
		return "Windows"
	}
	name := w.product
	if w.build >= 22000 && strings.HasPrefix(name, "Windows 10") {
		name = "Windows 11" + strings.TrimPrefix(name, "Windows 10")
	}
	return fmt.Sprintf("%s %s (build 10.0.%d.%d)", name, w.display, w.build, w.ubr)
}

// windowsCPEProduct az NVD-ben használt CPE terméknevet adja (pl. windows_11_23h2).
func windowsCPEProduct(w winVer) string {
	if strings.EqualFold(w.installType, "Server") || strings.Contains(w.product, "Server") {
		switch w.build {
		case 26100:
			return "windows_server_2025"
		case 25398:
			return "windows_server_2022_23h2"
		case 20348:
			return "windows_server_2022"
		case 17763:
			return "windows_server_2019"
		case 14393:
			return "windows_server_2016"
		}
		return ""
	}
	if w.display == "" {
		return ""
	}
	if w.build >= 22000 {
		return "windows_11_" + strings.ToLower(w.display)
	}
	return "windows_10_" + strings.ToLower(w.display)
}

func collectSystem(ctx context.Context, cfg *Config, inv *Inventory) {
	if cfg.ScanOSPackages {
		if w, err := readWinVer(); err == nil {
			if prod := windowsCPEProduct(w); prod != "" {
				inv.Add(Component{
					Name: prod, Vendor: "microsoft", Kind: "os", CPE: "o:microsoft:" + prod,
					Version: fmt.Sprintf("10.0.%d.%d", w.build, w.ubr),
				}, "Windows")
			} else {
				slog.Warn("ismeretlen Windows verzió, OS-ellenőrzés kihagyva", "build", w.build)
			}
		}
	}
	if cfg.ScanInstalledSoftware {
		collectUninstall(cfg, inv)
	}
}

func collectUninstall(cfg *Config, inv *Inventory) {
	type root struct {
		hive  registry.Key
		path  string
		flags uint32
		label string
	}
	roots := []root{
		{registry.LOCAL_MACHINE, uninstallKey, registry.WOW64_64KEY, "HKLM"},
		{registry.LOCAL_MACHINE, uninstallKey, registry.WOW64_32KEY, "HKLM(x86)"},
	}
	if hku, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		sids, _ := hku.ReadSubKeyNames(-1)
		hku.Close()
		for _, sid := range sids {
			if strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasSuffix(sid, "_Classes") {
				roots = append(roots, root{registry.USERS, sid + `\` + uninstallKey, 0, `HKU\` + sid})
			}
		}
	}
	for _, r := range roots {
		k, err := registry.OpenKey(r.hive, r.path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|r.flags)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, n := range names {
			sk, err := registry.OpenKey(r.hive, r.path+`\`+n, registry.QUERY_VALUE|r.flags)
			if err != nil {
				continue
			}
			dn, _, _ := sk.GetStringValue("DisplayName")
			dv, _, _ := sk.GetStringValue("DisplayVersion")
			pub, _, _ := sk.GetStringValue("Publisher")
			loc, _, _ := sk.GetStringValue("InstallLocation")
			sys, _, _ := sk.GetIntegerValue("SystemComponent")
			parent, _, _ := sk.GetStringValue("ParentKeyName")
			rel, _, _ := sk.GetStringValue("ReleaseType")
			sk.Close()
			if dn == "" || dv == "" || sys == 1 || parent != "" || strings.Contains(rel, "Update") || rel == "Hotfix" || cfg.softwareExcluded(dn) {
				continue
			}
			if loc == "" {
				loc = r.label + `\...\Uninstall\` + n
			}
			inv.Add(Component{Name: dn, Version: dv, Vendor: pub, Kind: "software"}, loc)
		}
	}
}
