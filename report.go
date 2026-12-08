package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

type Report struct {
	AgentID     string         `json:"agent_id"`
	BackURL     string         `json:"-"`
	Host        string         `json:"host"`
	OS          string         `json:"os"`
	Agent       string         `json:"agent_version"`
	Started     time.Time      `json:"started"`
	DurationSec float64        `json:"duration_sec"`
	Counts      map[string]int `json:"counts"`
	KEVCount    int            `json:"kev_count"`
	NewCount    int            `json:"new_count"`
	Errors      []string       `json:"errors,omitempty"`
	Findings    []*Finding     `json:"findings"`
	Components  []*Component   `json:"components"`
	Files       []string       `json:"-"`
}

func (r *Report) maxSeverityRank() int {
	m := -1
	for _, f := range r.Findings {
		m = max(m, sevRank(f.Severity))
	}
	return m
}

func writeReports(cfg *Config, rep *Report) error {
	if err := os.MkdirAll(cfg.ReportDir, 0o750); err != nil {
		return err
	}
	ts := rep.Started.Format("20060102-150405")
	jb, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	var hb strings.Builder
	if err := htmlTpl.Execute(&hb, rep); err != nil {
		return err
	}
	for _, f := range []struct{ name, data string }{
		{"report-" + ts + ".json", string(jb)}, {"report-" + ts + ".html", hb.String()},
		{"latest.json", string(jb)}, {"latest.html", hb.String()},
	} {
		p := filepath.Join(cfg.ReportDir, f.name)
		if err := os.WriteFile(p, []byte(f.data), 0o640); err != nil {
			return err
		}
		if strings.HasPrefix(f.name, "latest") {
			rep.Files = append(rep.Files, p)
		}
	}
	// régi riportok törlése
	old, _ := filepath.Glob(filepath.Join(cfg.ReportDir, "report-*.json"))
	sort.Strings(old)
	for len(old) > cfg.KeepReports && cfg.KeepReports > 0 {
		os.Remove(old[0])
		os.Remove(strings.TrimSuffix(old[0], ".json") + ".html")
		old = old[1:]
	}
	return nil
}

func printSummary(w io.Writer, rep *Report, quiet bool) {
	fmt.Fprintf(w, "\n%s – %s\nKomponensek: %d | Találatok: %d (KRITIKUS %d, MAGAS %d, KÖZEPES %d, ALACSONY %d, ismeretlen %d) | Aktívan kihasznált (KEV): %d | Új: %d\n",
		rep.Host, rep.OS, len(rep.Components), len(rep.Findings), rep.Counts["CRITICAL"], rep.Counts["HIGH"],
		rep.Counts["MEDIUM"], rep.Counts["LOW"], rep.Counts["UNKNOWN"], rep.KEVCount, rep.NewCount)
	if !quiet && len(rep.Findings) > 0 {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "\nSÚLYOSSÁG\tKOMPONENS\tVERZIÓ\tSÉRÜLÉKENYSÉG\tJAVÍTVA\tKEV")
		for _, f := range rep.Findings {
			kev := ""
			if f.KEV {
				kev = "IGEN"
			}
			id := f.ID
			if len(f.CVEs) > 0 && f.CVEs[0] != f.ID {
				id += " (" + f.CVEs[0] + ")"
			}
			fixed := f.FixedIn
			if fixed == "" {
				fixed = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", f.Severity, truncate(f.Component.Name, 45), truncate(f.Component.Version, 24), id, fixed, kev)
		}
		tw.Flush()
	}
	for _, e := range rep.Errors {
		fmt.Fprintln(w, "Figyelmeztetés:", e)
	}
	for _, f := range rep.Files {
		fmt.Fprintln(w, "Riport:", f)
	}
}

// ---------- webhook értesítés (Teams / Slack / általános JSON) ----------

func notify(ctx context.Context, cfg *Config, rep *Report) {
	if cfg.WebhookURL == "" {
		return
	}
	min := sevRank(cfg.NotifyMinSeverity)
	var sel []*Finding
	for _, f := range rep.Findings {
		if f.New && (f.KEV || sevRank(f.Severity) >= min) {
			sel = append(sel, f)
		}
	}
	if len(sel) == 0 {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "**CVEfinder – %s**: %d új sérülékenység (összes nyitott: %d, KEV: %d)\n\n", rep.Host, len(sel), len(rep.Findings), rep.KEVCount)
	for i, f := range sel {
		if i == 20 {
			fmt.Fprintf(&b, "- … és még %d\n", len(sel)-20)
			break
		}
		kev := ""
		if f.KEV {
			kev = " ⚠ AKTÍVAN KIHASZNÁLT"
		}
		fixed := f.FixedIn
		if fixed == "" {
			fixed = "nincs"
		}
		fmt.Fprintf(&b, "- [%s] %s %s – %s%s (javítva: %s)\n", f.Severity, f.Component.Name, f.Component.Version, f.ID, kev, fixed)
	}
	payload := map[string]any{"text": b.String(), "host": rep.Host, "findings": sel}
	if err := doJSON(ctx, "POST", cfg.WebhookURL, payload, nil, nil); err != nil {
		slog.Warn("webhook értesítés sikertelen", "err", err)
	}
}

// ---------- HTML riport ----------

var htmlTpl = template.Must(template.New("r").Funcs(template.FuncMap{
	"lower": strings.ToLower,
	"join":  strings.Join,
	"sevhu": func(s string) string {
		return map[string]string{"CRITICAL": "Kritikus", "HIGH": "Magas", "MEDIUM": "Közepes", "LOW": "Alacsony"}[s] + map[bool]string{true: "Ismeretlen"}[sevRank(s) == 0]
	},
	"ts":    func(t time.Time) string { return t.Format("2006-01-02 15:04") },
	"dur":   func(s float64) string { return (time.Duration(s) * time.Second).String() },
	"count": func(m map[string]int, k string) int { return m[k] },
	"short": func(s string) string { return truncate(s, 300) },
}).Parse(`<!doctype html>
<html lang="hu"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CVEfinder – {{.Host}}</title>
<style>` + baseCSS + `</style></head><body><div class="wrap">
{{with .BackURL}}<div class="small"><a href="{{.}}">← Vissza az áttekintéshez</a></div>{{end}}
<h1>Sérülékenység-riport – {{.Host}}</h1>
<div class="mut">{{.OS}} · vizsgálat: {{ts .Started}} · időtartam: {{dur .DurationSec}} · CVEfinder {{.Agent}}</div>
<div class="cards">
<div class="card"><span class="mut">Komponens</span><b>{{len .Components}}</b></div>
<div class="card"><span class="mut">Találat</span><b>{{len .Findings}}</b></div>
<div class="card c-KEV"><span class="mut">Aktívan kihasznált</span><b>{{.KEVCount}}</b></div>
<div class="card c-CRITICAL"><span class="mut">Kritikus</span><b>{{count .Counts "CRITICAL"}}</b></div>
<div class="card c-HIGH"><span class="mut">Magas</span><b>{{count .Counts "HIGH"}}</b></div>
<div class="card c-MEDIUM"><span class="mut">Közepes</span><b>{{count .Counts "MEDIUM"}}</b></div>
<div class="card c-LOW"><span class="mut">Alacsony</span><b>{{count .Counts "LOW"}}</b></div>
<div class="card"><span class="mut">Új</span><b>{{.NewCount}}</b></div>
</div>
{{range .Errors}}<div class="err small">{{.}}</div>{{end}}
<div class="bar"><input id="q" placeholder="Szűrés: komponens, CVE, leírás…"><select id="sev"><option value="0">Minden súlyosság</option><option value="1">≥ Alacsony</option><option value="2">≥ Közepes</option><option value="3">≥ Magas</option><option value="4">Kritikus</option></select><select id="kev"><option value="">Mind</option><option value="1">Csak KEV</option><option value="n">Csak új</option><option value="f">Csak javítható</option></select></div>
<div class="tbl"><table id="t"><thead><tr><th>Súlyosság</th><th>Komponens</th><th>Sérülékenység</th><th>Javítva ebben</th><th>Javítás / letöltés</th></tr></thead><tbody>
{{range .Findings}}<tr data-r="{{if eq .Severity "CRITICAL"}}4{{else if eq .Severity "HIGH"}}3{{else if eq .Severity "MEDIUM"}}2{{else if eq .Severity "LOW"}}1{{else}}0{{end}}" data-k="{{if .KEV}}1{{end}}" data-n="{{if .New}}1{{end}}" data-f="{{if .FixedIn}}1{{end}}">
<td><span class="sev s-{{.Severity}}">{{sevhu .Severity}}</span>{{if .Score}}<div class="small mut">CVSS {{printf "%.1f" .Score}}</div>{{end}}</td>
<td><b>{{.Component.Name}}</b><div><code>{{.Component.Version}}</code> <span class="small mut">{{.Component.Ecosystem}}{{if not .Component.Ecosystem}}{{.Component.Kind}}{{end}}</span></div>
{{with .Component.Locations}}<details class="small"><summary>{{len .}} hely</summary>{{range .}}<div><code>{{.}}</code></div>{{end}}</details>{{end}}</td>
<td><b>{{.ID}}</b> {{if .KEV}}<span class="kev">KEV</span>{{end}} {{if .New}}<span class="new">ÚJ</span>{{end}}
{{with .CVEs}}<div class="small">{{join . ", "}}</div>{{end}}<div class="small mut">{{short .Summary}}</div></td>
<td>{{if .FixedIn}}<code>{{.FixedIn}}</code>{{else}}<span class="mut">nincs javítás</span>{{end}}</td>
<td>{{with .Remediation}}<div class="small"><code>{{.}}</code></div>{{end}}<ul class="links small">{{range .PatchLinks}}<li><a href="{{.URL}}" target="_blank" rel="noopener">{{.Title}}</a></li>{{end}}</ul></td>
</tr>{{else}}<tr><td colspan="5">Nincs ismert sérülékenység a vizsgált komponensekben. ✔</td></tr>{{end}}
</tbody></table></div>
<details style="margin-top:16px"><summary>Teljes komponensleltár ({{len .Components}})</summary><div class="tbl"><table><thead><tr><th>Komponens</th><th>Verzió</th><th>Típus</th><th>Hely</th></tr></thead><tbody>
{{range .Components}}<tr><td>{{.Name}}</td><td><code>{{.Version}}</code></td><td class="small">{{.Ecosystem}}{{if not .Ecosystem}}{{.Kind}}{{end}}</td><td class="small">{{with .Locations}}{{index . 0}}{{if gt (len .) 1}} ({{len .}} hely){{end}}{{end}}</td></tr>{{end}}
</tbody></table></div></details>
</div>
<script>
const q=document.getElementById('q'),s=document.getElementById('sev'),k=document.getElementById('kev');
function f(){const t=q.value.toLowerCase(),m=+s.value,kv=k.value;for(const r of document.querySelectorAll('#t tbody tr[data-r]')){const ok=(!t||r.textContent.toLowerCase().includes(t))&&+r.dataset.r>=m&&(!kv||r.dataset[{'1':'k',n:'n',f:'f'}[kv]]);r.style.display=ok?'':'none'}}
q.oninput=s.onchange=k.onchange=f;
</script></body></html>`))
