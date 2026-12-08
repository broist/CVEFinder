# CVEfinder – sérülékenység-figyelő agent (Windows / Linux)

Egyetlen, függőség nélküli futtatható fájl (~10 MB, Go). Telepített szolgáltatásként folyamatosan
leltározza a gép összes komponensét, összeveti a legfrissebb sérülékenység-adatbázisokkal, és minden
találatnál megadja, **melyik verzió javítja** és **honnan tölthető le a patch**.

## Mit vizsgál?

| Réteg | Windows | Linux |
|---|---|---|
| Operációs rendszer | Windows 10/11 / Server 2016–2025 build + UBR → NVD (MSRC link, javító build) | – |
| OS csomagok | – | dpkg (Debian, Ubuntu), apk (Alpine), rpm (Rocky, AlmaLinux) → OSV |
| Telepített szoftverek | Registry Uninstall (HKLM 64/32 bit + minden felhasználó) → NVD CPE | – |
| Alkalmazás-függőségek (`scan_paths`) | npm (package-lock, yarn, pnpm, node_modules), Python (requirements, poetry/uv/Pipfile lock, telepített dist-info), Java (pom.xml, **JAR/WAR/EAR – beágyazott fat-jar is**), .NET (csproj, packages.config, packages.lock.json, `*.deps.json`), Go (go.mod + **lefordított Go binárisok** beágyazott függőségei), Rust (Cargo.lock), PHP (composer.lock), Ruby (Gemfile.lock) | ugyanez |

## Adatforrások

* **OSV.dev** – GitHub Advisory, PyPI, npm, Go, RustSec, Debian/Ubuntu/Alpine/Rocky/Alma security trackerek (batch lekérdezés, 1000 komponens / kérés)
* **NVD 2.0 API** – CVE + CPE (telepített szoftverek, Windows). Termékenként gyorsítótárazott, **inkrementális** frissítés (`lastModStartDate`)
* **CISA KEV** – aktívan kihasznált sérülékenységek megjelölése (naponta frissítve)

## Mit ad vissza egy találat?

Súlyosság (CVSS pontszám), CVE / GHSA azonosítók, rövid leírás, **javított verzió**, konkrét
javító parancs (`apt-get install --only-upgrade …`, `pip install --upgrade "x>=y"`, `npm install x@y`,
`dotnet add package …`, Windows Update build …), valamint linkek: javított csomag letöltési oldala
(PyPI / npm / Maven Central / NuGet / pkg.go.dev …), gyártói advisory / patch commit, MSRC Update Guide,
disztribúciós security tracker, OSV/NVD részletek.

Riportok: `latest.html` (szűrhető: súlyosság, KEV, új, csak javítható), `latest.json` (gépi feldolgozásra), időbélyeges archívum.

## Telepítés

### Windows (rendszergazdai PowerShell)
```powershell
.\cvefinder-windows-amd64.exe install
```
→ `C:\Program Files\CVEfinder\cvefinder.exe`, automatikus (késleltetett) indítású Windows szolgáltatás,
hibánál újraindul. Konfig/riport/napló: `C:\ProgramData\CVEfinder\`.

### Linux (root)
```bash
sudo ./cvefinder-linux-amd64 install
```
→ `/usr/local/bin/cvefinder`, systemd szolgáltatás (`cvefinder.service`). Konfig: `/etc/cvefinder/config.json`,
adatok és riportok: `/var/lib/cvefinder/`.

Vezérlés: `cvefinder status | stop | start | uninstall`

### Egyszeri vizsgálat (telepítés nélkül, pl. CI pipeline-ban)
```powershell
cvefinder scan -path C:\Projektek\alkalmazas -no-system -fail-on HIGH -out .\riport
```
Kilépési kód: `0` = nincs (ilyen súlyos) találat, `2` = van, `1` = hiba.

## Központi szerver és flotta-dashboard

Ugyanaz a bináris központi szerverként is fut: fogadja az agentek riportjait, és egy webes
dashboardon mutatja az összes gépet.

```powershell
# 1) Szerver gépen (rendszergazda / root):
cvefinder install -server
#   → kiírja: dashboard URL, felhasználó, jelszó, agent token, tanúsítvány (cert.pem) helye
#     és a kész agent-telepítő parancsot

# 2) Minden további gépen (a cert.pem-et előtte odamásolva):
cvefinder install -server-url https://SZERVER:8443 -token <AGENT_TOKEN> -ca cert.pem [-nvd-key KULCS]
```

**Dashboard (`https://SZERVER:8443/`, Basic Auth):**
* gépek listája: OS, utolsó jelentés, **„nem jelentkezik” jelzés** (alapból 26 óra után), találatok súlyosság szerint, KEV, új;
* **flotta-szintű sérülékenységlista**: melyik CVE hány gépet és melyik komponenseket érinti, szűrhető (KEV, csak javítható, súlyosság);
* sérülékenység-oldal (`/vuln?id=…`): érintett gépek, verziók, javító parancs, letöltési linkek;
* gépenkénti teljes riport (`/host/<id>`), JSON export (`/host/<id>/json`, `/api/v1/hosts`).

**Szerver konfiguráció (`server.json`)** – Windows: `C:\ProgramData\CVEfinder\server.json`, Linux: `/etc/cvefinder/server.json`

| Kulcs | Alapérték | Leírás |
|---|---|---|
| `listen` | `:8443` | Figyelési cím |
| `self_signed` | true | Saját tanúsítványt generál (10 év, a gép nevére és IP-címeire) |
| `tls_cert`, `tls_key` | – | Céges tanúsítvány (ekkor az agenteknek nem kell `-ca`) |
| `agent_token` | generált | Az agentek ezzel küldhetnek riportot |
| `dashboard_user`, `dashboard_password` | admin / generált | Dashboard belépés |
| `stale_hours` | 26 | Ennyi óra jelentés nélkül → „nem jelentkezik” |
| `data_dir` | `…\CVEfinder\server` | Gépenkénti utolsó riportok (gzip) |

Ha a `self_signed` false és nincs tanúsítvány megadva, sima HTTP-n fut – csak reverse proxy (pl. IIS / nginx TLS-sel) mögé tedd.
Szolgáltatás-vezérlés: `cvefinder status|stop|start|uninstall -server`.

## Konfiguráció (`config.json`)

| Kulcs | Alapérték | Leírás |
|---|---|---|
| `scan_paths` | Win: Program Files, Program Files (x86), C:\inetpub · Linux: /opt, /srv, /var/www, /usr/local | Alkalmazás-könyvtárak |
| `exclude_paths` | WindowsApps, /proc … | Kihagyott könyvtárak (prefix) |
| `interval_minutes` | 360 | Vizsgálati ciklus (perc) |
| `vuln_cache_hours` | 12 | NVD termék-adatok frissítési ideje |
| `nvd_api_key` | – | **Erősen ajánlott** ([ingyenes kulcs](https://nvd.nist.gov/developers/request-an-api-key)): kulcs nélkül 6,5 s / kérés, így az első Windows-vizsgálat több tíz perc. Környezeti változó: `CVEFINDER_NVD_API_KEY` |
| `min_severity` | – | Ez alatti találatok elhagyása (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`; KEV mindig marad) |
| `server_url`, `server_token`, `server_ca_file` | – | Központi szerver (az `install -server-url … -token … -ca …` kitölti) |
| `webhook_url` | – | Teams / Slack / egyéni webhook: **csak az új** találatokról küld értesítést |
| `notify_min_severity` | HIGH | Értesítési küszöb (KEV mindig értesít) |
| `proxy` | – | Pl. `http://proxy.ceg.hu:8080` |
| `exclude_software` | Update/KB/language pack minták | Regex lista a telepített szoftverek kizárására |
| `cpe_overrides` | {} | Kézi CPE-hozzárendelés: `{"Megjelenített név": "vendor:product"}`, vagy `"-"` = kihagyás |
| `scan_os_packages`, `scan_installed_software`, `scan_go_binaries` | true | Modulok ki/be |
| `keep_reports`, `max_depth`, `workers` | 30, 12, 8 | |

A konfiguráció minden ciklus előtt újratöltődik – módosítás után nem kell újraindítani a szolgáltatást.

## Hatékonyság

* Alacsony prioritáson fut (Windows: BELOW_NORMAL, Linux: nice 10), CGO nélküli statikus bináris.
* Párhuzamos leltározás, OSV batch lekérdezés; részletek csak az **új vagy módosult** advisory-khoz töltődnek le.
* NVD: CPE-hozzárendelés 90 napig, termékadatok inkrementálisan frissülnek.
* Beépített tartalék gyökértanúsítványok – minimal konténeren / CA-csomag nélküli szerveren is működik.

## Korlátok

* Telepített Windows szoftvereknél a CPE-egyeztetés név alapú (szigorú, hamis pozitívok ellen hangolt) – ha egy szoftver kimarad vagy rosszul párosul, `cpe_overrides`-szal javítható.
* RHEL / SUSE / egyéb disztribúciók OS csomagjait jelenleg nem ellenőrzi (az alkalmazás-függőségeket igen).
* Windows OS: a havi kumulatív frissítés buildszáma alapján dönt; az egyes KB-k telepítettségét nem vizsgálja külön.

## Fordítás
```powershell
.\build.ps1 -Version 1.0.0      # dist\ : windows-amd64/arm64, linux-amd64/arm64
go test ./...
```
