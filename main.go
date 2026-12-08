package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/kardianos/service"
)

var version = "1.1.0"

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func usage() {
	fmt.Fprintf(os.Stderr, `CVEfinder %s – komponens-sérülékenység kereső agent és központi szerver (Windows / Linux)

Agent:
  cvefinder scan [-path DIR]... [-no-system] [-out DIR] [-fail-on SEV] [-q] [-config F]
        Egyszeri vizsgálat: leltár + CVE ellenőrzés + riport (HTML/JSON)
  cvefinder install [-server-url URL -token T [-ca cert.pem]] [-nvd-key K] [-config F]
        Telepítés szolgáltatásként (Windows Service / systemd) és indítás;
        -server-url megadásával a riportokat a központi szervernek is elküldi
  cvefinder run [-config F]       Agent futtatása (a szolgáltatáskezelő hívja)

Központi szerver (dashboard):
  cvefinder install -server [-config F]   Szerver telepítése szolgáltatásként
  cvefinder server [-config F]            Szerver futtatása előtérben

Közös:
  cvefinder start | stop | status | uninstall [-server]
  cvefinder version

Alapértelmezett konfiguráció: agent %s, szerver %s
`, version, defaultConfigPath(), defaultServerConfigPath())
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	code := 0
	switch cmd {
	case "scan":
		code, err = cmdScan(args)
	case "run":
		err = cmdRun(args, false)
	case "server":
		err = cmdRun(args, true)
	case "install":
		err = cmdInstall(args)
	case "uninstall", "start", "stop", "status":
		err = cmdControl(cmd, args)
	case "version", "-v", "--version":
		fmt.Println("cvefinder", version, runtime.GOOS+"/"+runtime.GOARCH)
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Hiba:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func cmdScan(args []string) (int, error) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "konfigurációs fájl")
	var paths multiFlag
	fs.Var(&paths, "path", "vizsgálandó könyvtár (többször megadható; felülírja a config scan_paths-t)")
	noSystem := fs.Bool("no-system", false, "OS csomagok és telepített szoftverek kihagyása")
	out := fs.String("out", "", "riport kimeneti könyvtár")
	failOn := fs.String("fail-on", "", "2-es kilépési kód, ha van legalább ilyen súlyos találat (LOW|MEDIUM|HIGH|CRITICAL)")
	quiet := fs.Bool("q", false, "csak összegzés a konzolon")
	_ = fs.Parse(args)

	cfg, err := loadConfig(*cfgPath, false)
	if err != nil {
		return 1, err
	}
	if len(paths) > 0 {
		cfg.ScanPaths = nil
		for _, p := range paths {
			if a, err := filepath.Abs(p); err == nil {
				cfg.ScanPaths = append(cfg.ScanPaths, a)
			}
		}
	}
	if *noSystem {
		cfg.ScanOSPackages, cfg.ScanInstalledSoftware = false, false
	}
	if *out != "" {
		cfg.ReportDir = *out
	}
	setupLogging(cfg.DataDir, "", false)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rep, err := runCycle(ctx, cfg, loadCache(cfg))
	if err != nil {
		return 1, err
	}
	printSummary(os.Stdout, rep, *quiet)
	if *failOn != "" && rep.maxSeverityRank() >= sevRank(*failOn) {
		return 2, nil
	}
	return 0, nil
}

// ---------- szolgáltatások ----------

type agentProgram struct {
	cfgPath string
	cancel  context.CancelFunc
	done    chan struct{}
}

func (p *agentProgram) Start(s service.Service) error {
	cfg, err := loadConfig(p.cfgPath, true)
	if err != nil {
		return err
	}
	setupLogging(cfg.DataDir, "agent.log", true)
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel, p.done = cancel, make(chan struct{})
	go func() { defer close(p.done); agentLoop(ctx, p.cfgPath, cfg) }()
	return nil
}

func (p *agentProgram) Stop(s service.Service) error {
	if p.cancel != nil {
		p.cancel()
		select {
		case <-p.done:
		case <-time.After(20 * time.Second):
		}
	}
	return nil
}

type serverProgram struct {
	cfgPath string
	srv     *server
}

func (p *serverProgram) Start(s service.Service) error {
	cfg, _, err := loadServerConfig(p.cfgPath)
	if err != nil {
		return err
	}
	setupLogging(cfg.DataDir, "server.log", true)
	p.srv = newServer(cfg)
	return p.srv.start()
}

func (p *serverProgram) Stop(s service.Service) error {
	if p.srv != nil {
		p.srv.stop()
	}
	return nil
}

func installedExePath() string {
	if runtime.GOOS == "windows" {
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		return filepath.Join(pf, "CVEfinder", "cvefinder.exe")
	}
	return "/usr/local/bin/cvefinder"
}

func newService(isServer bool, cfgPath, exe string) (service.Service, error) {
	opt := service.KeyValue{"StartType": "automatic", "DelayedAutoStart": true, "OnFailure": "restart", "Restart": "on-failure"}
	if isServer {
		return service.New(&serverProgram{cfgPath: cfgPath}, &service.Config{
			Name: "cvefinder-server", DisplayName: "CVEfinder Server",
			Description: "CVEfinder központi szerver: fogadja az agentek riportjait és flotta-dashboardot szolgáltat.",
			Executable:  exe, Arguments: []string{"server", "-config", cfgPath}, Option: opt,
		})
	}
	return service.New(&agentProgram{cfgPath: cfgPath}, &service.Config{
		Name: "cvefinder", DisplayName: "CVEfinder Agent",
		Description: "Folyamatosan ellenőrzi a telepített komponenseket ismert sérülékenységekre (CVE / OSV / NVD / CISA KEV).",
		Executable:  exe, Arguments: []string{"run", "-config", cfgPath}, Option: opt,
	})
}

func defaultPathFor(isServer bool) string {
	if isServer {
		return defaultServerConfigPath()
	}
	return defaultConfigPath()
}

func cmdRun(args []string, isServer bool) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", defaultPathFor(isServer), "konfigurációs fájl")
	_ = fs.Parse(args)
	exe, _ := os.Executable()
	s, err := newService(isServer, *cfgPath, exe)
	if err != nil {
		return err
	}
	return s.Run()
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	isServer := fs.Bool("server", false, "a központi szervert telepíti (agent helyett)")
	cfgPath := fs.String("config", "", "konfigurációs fájl")
	serverURL := fs.String("server-url", "", "központi szerver címe, pl. https://cvefinder.ceg.local:8443")
	token := fs.String("token", "", "agent token (a szerver server.json fájljából)")
	ca := fs.String("ca", "", "a szerver önaláírt tanúsítványa (cert.pem)")
	nvdKey := fs.String("nvd-key", "", "NVD API kulcs")
	_ = fs.Parse(args)
	if *cfgPath == "" {
		*cfgPath = defaultPathFor(*isServer)
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dst := installedExePath()
	if !strings.EqualFold(filepath.Clean(self), filepath.Clean(dst)) {
		if err := copyFile(self, dst); err != nil {
			return fmt.Errorf("bináris másolása ide: %s: %w (rendszergazdaként / root-ként futtassa)", dst, err)
		}
	}

	if *isServer {
		scfg, _, err := loadServerConfig(*cfgPath)
		if err != nil {
			return fmt.Errorf("szerver konfiguráció: %w", err)
		}
		if err := installAndStart(true, *cfgPath, dst); err != nil {
			return err
		}
		host, _ := os.Hostname()
		port := scfg.Listen
		if strings.HasPrefix(port, ":") {
			port = host + port
		}
		scheme := "https"
		if scfg.TLSCert == "" && !scfg.SelfSigned {
			scheme = "http"
		}
		cert := filepath.Join(scfg.DataDir, "cert.pem")
		fmt.Printf("CVEfinder szerver telepítve és elindítva.\n  Dashboard:    %s://%s/\n  Felhasználó:  %s\n  Jelszó:       %s\n  Agent token:  %s\n  Konfiguráció: %s\n",
			scheme, port, scfg.DashboardUser, scfg.DashboardPassword, scfg.AgentToken, *cfgPath)
		caArg := ""
		if scfg.TLSCert == "" && scfg.SelfSigned {
			fmt.Printf("  Tanúsítvány:  %s  (másold az agent gépekre)\n", cert)
			caArg = " -ca cert.pem"
		}
		fmt.Printf("\nAgent telepítése a többi gépen:\n  cvefinder install -server-url %s://%s -token %s%s\n", scheme, port, scfg.AgentToken, caArg)
		return nil
	}

	cfg, err := loadConfig(*cfgPath, true)
	if err != nil {
		return fmt.Errorf("konfiguráció: %w", err)
	}
	if *serverURL != "" || *token != "" || *ca != "" || *nvdKey != "" {
		if *serverURL != "" {
			cfg.ServerURL = *serverURL
		}
		if *token != "" {
			cfg.ServerToken = *token
		}
		if *nvdKey != "" {
			cfg.NVDAPIKey = *nvdKey
		}
		if *ca != "" { // a tanúsítványt az adatkönyvtárba másoljuk, hogy a forrás törölhető legyen
			caDst := filepath.Join(cfg.DataDir, "server-ca.pem")
			if err := copyFile(*ca, caDst); err != nil {
				return fmt.Errorf("CA másolása: %w", err)
			}
			cfg.ServerCAFile = caDst
		}
		if err := saveConfig(*cfgPath, cfg); err != nil {
			return err
		}
	}
	if err := installAndStart(false, *cfgPath, dst); err != nil {
		return err
	}
	fmt.Printf("CVEfinder agent telepítve és elindítva.\n  Bináris:      %s\n  Konfiguráció: %s\n  Riportok:     %s\n  Napló:        %s\n",
		dst, *cfgPath, cfg.ReportDir, filepath.Join(cfg.DataDir, "agent.log"))
	if cfg.ServerURL != "" {
		fmt.Println("  Szerver:     ", cfg.ServerURL)
	}
	if cfg.NVDAPIKey == "" {
		fmt.Println("Tipp: ingyenes NVD API kulccsal (https://nvd.nist.gov/developers/request-an-api-key) kb. 10x gyorsabb a szoftverek ellenőrzése: -nvd-key")
	}
	return nil
}

func installAndStart(isServer bool, cfgPath, exe string) error {
	s, err := newService(isServer, cfgPath, exe)
	if err != nil {
		return err
	}
	if st, err := s.Status(); err == nil && st != service.StatusUnknown {
		_ = s.Stop() // már telepítve: frissítés
		_ = s.Uninstall()
	}
	if err := s.Install(); err != nil {
		return fmt.Errorf("szolgáltatás telepítése: %w", err)
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("szolgáltatás indítása: %w", err)
	}
	return nil
}

func cmdControl(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	isServer := fs.Bool("server", false, "a központi szerver szolgáltatására vonatkozik")
	cfgPath := fs.String("config", "", "konfigurációs fájl")
	_ = fs.Parse(args)
	if *cfgPath == "" {
		*cfgPath = defaultPathFor(*isServer)
	}
	s, err := newService(*isServer, *cfgPath, installedExePath())
	if err != nil {
		return err
	}
	switch cmd {
	case "start":
		return s.Start()
	case "stop":
		return s.Stop()
	case "uninstall":
		_ = s.Stop()
		if err := s.Uninstall(); err != nil {
			return err
		}
		fmt.Println("Szolgáltatás eltávolítva. Adatok és konfiguráció megmaradtak:", defaultDataDir())
		return nil
	case "status":
		st, err := s.Status()
		if err != nil {
			return err
		}
		fmt.Println(map[service.Status]string{service.StatusRunning: "fut", service.StatusStopped: "leállítva", service.StatusUnknown: "ismeretlen"}[st])
	}
	return nil
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		// futó exe nem írható felül, de átnevezhető
		_ = os.Remove(dst + ".old")
		_ = os.Rename(dst, dst+".old")
	}
	return os.Rename(tmp, dst)
}
