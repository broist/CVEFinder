//go:build linux

package main

import (
	"bufio"
	"context"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

func setLowPriority() { _ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10) }

func systemInfo() string {
	osr := readOSRelease()
	var u syscall.Utsname
	kernel := ""
	if syscall.Uname(&u) == nil {
		b := make([]byte, 0, len(u.Release))
		for _, c := range u.Release {
			if c == 0 {
				break
			}
			b = append(b, byte(c))
		}
		kernel = " (kernel " + string(b) + ")"
	}
	if n := osr["PRETTY_NAME"]; n != "" {
		return n + kernel
	}
	return "Linux" + kernel
}

func readOSRelease() map[string]string {
	m := map[string]string{}
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), "="); ok {
				m[k] = strings.Trim(v, `"'`)
			}
		}
		f.Close()
		break
	}
	return m
}

func collectSystem(ctx context.Context, cfg *Config, inv *Inventory) {
	if !cfg.ScanOSPackages {
		return
	}
	osr := readOSRelease()
	eco := distroEcosystem(osr)
	if eco == "" {
		slog.Warn("a disztribúció OS-csomagjai nem ellenőrizhetők OSV-vel", "id", osr["ID"], "version", osr["VERSION_ID"])
		return
	}
	switch {
	case fileExists("/var/lib/dpkg/status"):
		parseDpkg("/var/lib/dpkg/status", eco, inv)
	case fileExists("/lib/apk/db/installed"):
		parseApk("/lib/apk/db/installed", eco, inv)
	default:
		parseRpm(ctx, eco, inv)
	}
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func parseDpkg(p, eco string, inv *Inventory) {
	var pkg, status, ver, src string
	flush := func() {
		if pkg != "" && ver != "" && strings.HasSuffix(status, " installed") {
			name, sv := pkg, ver
			if src != "" {
				n, rest, _ := strings.Cut(src, " ")
				name = n
				if a, b := strings.Index(rest, "("), strings.Index(rest, ")"); a >= 0 && b > a {
					sv = rest[a+1 : b]
				}
			}
			inv.Add(Component{Name: name, Version: sv, Ecosystem: eco, Kind: "os-package"}, "pkg:"+pkg)
		}
		pkg, status, ver, src = "", "", "", ""
	}
	eachLine(p, func(l string) {
		if l == "" {
			flush()
			return
		}
		k, v, ok := strings.Cut(l, ": ")
		if !ok || l[0] == ' ' {
			return
		}
		switch k {
		case "Package":
			pkg = v
		case "Status":
			status = v
		case "Version":
			ver = v
		case "Source":
			src = v
		}
	})
	flush()
}

func parseApk(p, eco string, inv *Inventory) {
	var name, ver, origin string
	flush := func() {
		n := origin
		if n == "" {
			n = name
		}
		if n != "" && ver != "" {
			inv.Add(Component{Name: n, Version: ver, Ecosystem: eco, Kind: "os-package"}, "pkg:"+name)
		}
		name, ver, origin = "", "", ""
	}
	eachLine(p, func(l string) {
		switch {
		case l == "":
			flush()
		case strings.HasPrefix(l, "P:"):
			name = l[2:]
		case strings.HasPrefix(l, "V:"):
			ver = l[2:]
		case strings.HasPrefix(l, "o:"):
			origin = l[2:]
		}
	})
	flush()
}

func parseRpm(ctx context.Context, eco string, inv *Inventory) {
	out, err := exec.CommandContext(ctx, "rpm", "-qa", "--qf", `%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\n`).Output()
	if err != nil {
		slog.Warn("rpm lekérdezés sikertelen", "err", err)
		return
	}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 3 || f[0] == "gpg-pubkey" {
			continue
		}
		v := f[2]
		if f[1] != "0" && f[1] != "" {
			v = f[1] + ":" + v
		}
		inv.Add(Component{Name: f[0], Version: v, Ecosystem: eco, Kind: "os-package"}, "pkg:"+f[0])
	}
}
