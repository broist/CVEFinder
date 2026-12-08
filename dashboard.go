package main

import (
	"fmt"
	"html/template"
	"net/url"
	"strings"
	"time"
)

const baseCSS = `
:root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--mut:#5d6675;--bd:#e2e5ea;--crit:#b3261e;--high:#d9480f;--med:#b8860b;--low:#2f6fb3;--unk:#6b7280;--ok:#2e7d32}
@media (prefers-color-scheme:dark){:root{--bg:#111418;--card:#1a1e24;--fg:#e6e8eb;--mut:#9aa3af;--bd:#2c323a;--crit:#ff6b60;--high:#ff8c42;--med:#e5b93f;--low:#6aa8ff;--unk:#9aa3af;--ok:#66bb6a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1400px;margin:0 auto;padding:20px 16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:24px 0 8px}.mut{color:var(--mut)}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:10px 14px;min-width:120px}
.card b{display:block;font-size:24px}
.c-CRITICAL b{color:var(--crit)}.c-HIGH b{color:var(--high)}.c-MEDIUM b{color:var(--med)}.c-LOW b{color:var(--low)}.c-KEV b{color:var(--crit)}
.bar{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}
input,select,button{background:var(--card);color:var(--fg);border:1px solid var(--bd);border-radius:6px;padding:6px 10px;font:inherit}
input{flex:1;min-width:200px}button{cursor:pointer;padding:2px 8px;font-size:12px}
.tbl{overflow-x:auto;background:var(--card);border:1px solid var(--bd);border-radius:8px}
table{border-collapse:collapse;width:100%}th,td{padding:8px 10px;border-bottom:1px solid var(--bd);vertical-align:top;text-align:left}
th{font-size:12px;text-transform:uppercase;color:var(--mut);position:sticky;top:0;background:var(--card)}
td.n{text-align:right;font-variant-numeric:tabular-nums}
.sev{font-weight:600;padding:2px 8px;border-radius:10px;color:#fff;font-size:12px;white-space:nowrap}
.s-CRITICAL{background:var(--crit)}.s-HIGH{background:var(--high)}.s-MEDIUM{background:var(--med)}.s-LOW{background:var(--low)}.s-UNKNOWN{background:var(--unk)}
.kev{background:var(--crit);color:#fff;font-size:11px;padding:1px 6px;border-radius:4px;font-weight:700}
.new{background:var(--ok);color:#fff;font-size:11px;padding:1px 6px;border-radius:4px}
.stale{background:var(--high);color:#fff;font-size:11px;padding:1px 6px;border-radius:4px}
.zero{color:var(--mut)}.crit{color:var(--crit);font-weight:700}.high{color:var(--high);font-weight:600}
code{font-family:ui-monospace,Consolas,monospace;font-size:12px;background:var(--bg);padding:2px 4px;border-radius:4px;word-break:break-all}
a{color:var(--low)}ul.links{margin:0;padding-left:16px}details summary{cursor:pointer;color:var(--mut)}
.err{background:var(--card);border-left:4px solid var(--high);padding:8px 12px;margin:8px 0}
.small{font-size:12px}
`

var dashFuncs = template.FuncMap{
	"sevhu": func(s string) string {
		if v, ok := map[string]string{"CRITICAL": "Kritikus", "HIGH": "Magas", "MEDIUM": "Közepes", "LOW": "Alacsony"}[s]; ok {
			return v
		}
		return "Ismeretlen"
	},
	"ago": func(now, t time.Time) string {
		d := now.Sub(t)
		switch {
		case d < time.Minute:
			return "épp most"
		case d < time.Hour:
			return fmt.Sprintf("%d perce", int(d.Minutes()))
		case d < 48*time.Hour:
			return fmt.Sprintf("%d órája", int(d.Hours()))
		}
		return fmt.Sprintf("%d napja", int(d.Hours()/24))
	},
	"isStale": func(now, t time.Time, stale time.Duration) bool { return now.Sub(t) > stale },
	"get":     func(m map[string]int, k string) int { return m[k] },
	"ts":      func(t time.Time) string { return t.Local().Format("2006-01-02 15:04") },
	"join":    strings.Join,
	"q":       url.QueryEscape,
	"short":   func(s string) string { return truncate(s, 220) },
	"first": func(n int, s []string) string {
		if len(s) <= n {
			return strings.Join(s, ", ")
		}
		return strings.Join(s[:n], ", ") + fmt.Sprintf(" … (+%d)", len(s)-n)
	},
	"sevnum": sevRank,
}

var dashTpl = template.Must(template.New("dash").Funcs(dashFuncs).Parse(`<!doctype html>
<html lang="hu"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="300"><title>CVEfinder – áttekintés</title><style>` + baseCSS + `</style></head><body><div class="wrap">
<h1>CVEfinder – flotta áttekintés</h1>
<div class="mut">Frissítve: {{ts .Now}} · automatikus frissítés 5 percenként</div>
<div class="cards">
<div class="card"><span class="mut">Gépek</span><b>{{len .Hosts}}</b></div>
<div class="card c-HIGH"><span class="mut">Nem jelentkezik</span><b>{{.StaleCount}}</b></div>
<div class="card c-KEV"><span class="mut">KEV-érintett gép</span><b>{{.KEVHosts}}</b></div>
<div class="card c-KEV"><span class="mut">KEV sérülékenység</span><b>{{.KEVVulns}}</b></div>
<div class="card c-CRITICAL"><span class="mut">Kritikus találat</span><b>{{.Crit}}</b></div>
<div class="card"><span class="mut">Összes találat</span><b>{{.Total}}</b></div>
<div class="card"><span class="mut">Egyedi sérülékenység</span><b>{{.VulnTotal}}</b></div>
</div>

<h2>Gépek</h2>
<div class="tbl"><table><thead><tr><th>Gép</th><th>Operációs rendszer</th><th>Utolsó jelentés</th><th>Krit.</th><th>Magas</th><th>Közep.</th><th>Alacs.</th><th>KEV</th><th>Új</th><th>Komp.</th><th></th></tr></thead><tbody>
{{$now := .Now}}{{$stale := .Stale}}
{{range .Hosts}}<tr>
<td><a href="/host/{{.ID}}"><b>{{.Host}}</b></a>{{if .Errors}} <span class="small mut" title="{{join .Errors "; "}}">⚠ {{len .Errors}} hiba</span>{{end}}<div class="small mut">agent {{.Agent}}</div></td>
<td class="small">{{.OS}}</td>
<td class="small">{{ago $now .LastSeen}}{{if isStale $now .LastSeen $stale}} <span class="stale">NEM JELENTKEZIK</span>{{end}}</td>
<td class="n {{if get .Counts "CRITICAL"}}crit{{else}}zero{{end}}">{{get .Counts "CRITICAL"}}</td>
<td class="n {{if get .Counts "HIGH"}}high{{else}}zero{{end}}">{{get .Counts "HIGH"}}</td>
<td class="n">{{get .Counts "MEDIUM"}}</td><td class="n">{{get .Counts "LOW"}}</td>
<td class="n">{{if .KEV}}<span class="kev">{{.KEV}}</span>{{else}}<span class="zero">0</span>{{end}}</td>
<td class="n">{{.New}}</td><td class="n">{{.Comps}}</td>
<td><form method="post" action="/host/{{.ID}}/delete" onsubmit="return confirm('Eltávolítod {{.Host}} gépet a dashboardról? (Ha az agent fut, a következő jelentéssel visszakerül.)')"><button title="Eltávolítás a dashboardról">✕</button></form></td>
</tr>{{else}}<tr><td colspan="11">Még egy agent sem jelentett. Telepítés: <code>cvefinder install -server-url https://SZERVER:8443 -token TOKEN -ca cert.pem</code></td></tr>{{end}}
</tbody></table></div>

<h2>Sérülékenységek a teljes flottában</h2>
<div class="bar"><input id="q" placeholder="Szűrés: CVE, komponens, gép…"><select id="sev"><option value="0">Minden súlyosság</option><option value="2">≥ Közepes</option><option value="3">≥ Magas</option><option value="4">Kritikus</option></select><select id="kev"><option value="">Mind</option><option value="k">Csak KEV</option><option value="f">Csak javítható</option></select></div>
<div class="tbl"><table id="t"><thead><tr><th>Súlyosság</th><th>Sérülékenység</th><th>Érintett gépek</th><th>Komponensek</th></tr></thead><tbody>
{{range .Vulns}}<tr data-r="{{sevnum .Severity}}" data-k="{{if .KEV}}1{{end}}" data-f="{{if .Fixable}}1{{end}}">
<td><span class="sev s-{{.Severity}}">{{sevhu .Severity}}</span>{{if .Score}}<div class="small mut">CVSS {{printf "%.1f" .Score}}</div>{{end}}</td>
<td><a href="/vuln?id={{q .ID}}"><b>{{.ID}}</b></a> {{if .KEV}}<span class="kev">KEV</span>{{end}}{{if not .Fixable}} <span class="small mut">nincs javítás</span>{{end}}
{{with .CVEs}}<div class="small">{{join . ", "}}</div>{{end}}<div class="small mut">{{short .Summary}}</div></td>
<td><b>{{len .Hosts}}</b><div class="small mut">{{first 5 .Hosts}}</div></td>
<td class="small">{{first 4 .Comps}}</td>
</tr>{{else}}<tr><td colspan="4">Nincs ismert sérülékenység. ✔</td></tr>{{end}}
</tbody></table></div>
{{if gt .VulnTotal .ShownVulnLimit}}<p class="small mut">Az első {{.ShownVulnLimit}} látszik a {{.VulnTotal}}-ből (prioritás szerint). Teljes lista: gépenkénti riport / <code>/api/v1/hosts</code>.</p>{{end}}
</div>
<script>
const q=document.getElementById('q'),s=document.getElementById('sev'),k=document.getElementById('kev');
function f(){const t=q.value.toLowerCase(),m=+s.value,kv=k.value;for(const r of document.querySelectorAll('#t tbody tr[data-r]')){const ok=(!t||r.textContent.toLowerCase().includes(t))&&+r.dataset.r>=m&&(!kv||r.dataset[kv]);r.style.display=ok?'':'none'}}
q.oninput=s.onchange=k.onchange=f;
</script></body></html>`))

var vulnTpl = template.Must(template.New("vuln").Funcs(dashFuncs).Parse(`<!doctype html>
<html lang="hu"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.ID}} – CVEfinder</title><style>` + baseCSS + `</style></head><body><div class="wrap">
<div class="small"><a href="/">← Vissza az áttekintéshez</a></div>
<h1>{{.ID}} {{if .V.KEV}}<span class="kev">AKTÍVAN KIHASZNÁLT (KEV)</span>{{end}}</h1>
<div><span class="sev s-{{.V.Severity}}">{{sevhu .V.Severity}}</span> {{if .V.Score}}CVSS {{printf "%.1f" .V.Score}}{{end}} {{with .V.CVEs}}· {{join . ", "}}{{end}}</div>
<p>{{.V.Summary}}</p>
<h2>Érintett gépek ({{len .V.Hosts}})</h2>
<div class="tbl"><table><thead><tr><th>Gép</th><th>Komponens</th><th>Verzió</th><th>Javítva ebben</th><th>Javítás / letöltés</th></tr></thead><tbody>
{{range .Hits}}<tr><td><a href="/host/{{.HostID}}">{{.Host}}</a></td><td>{{.F.Component.Name}}<div class="small mut">{{.F.Component.Ecosystem}}</div></td>
<td><code>{{.F.Component.Version}}</code></td><td>{{if .F.FixedIn}}<code>{{.F.FixedIn}}</code>{{else}}<span class="mut">nincs</span>{{end}}</td>
<td>{{with .F.Remediation}}<div class="small"><code>{{.}}</code></div>{{end}}<ul class="links small">{{range .F.PatchLinks}}<li><a href="{{.URL}}" target="_blank" rel="noopener">{{.Title}}</a></li>{{end}}</ul></td></tr>{{end}}
</tbody></table></div></div></body></html>`))
