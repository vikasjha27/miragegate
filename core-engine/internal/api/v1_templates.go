// v1_templates.go holds the HTMX-rendered HTML fragments for the v1 API:
// KPI stat cards, the Threat Radar rows, and the forensic actor detail
// slide-over (timeline, mutation diffs, bundle download).
package api

import (
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/miragegate/miragegate/core-engine/internal/correlator"
	"github.com/miragegate/miragegate/core-engine/internal/model"
)

// ── KPI stats cards ───────────────────────────────────────────────────────

var statsV1Tmpl = template.Must(template.New("stats-v1").Parse(`
<div class="p-4 rounded-xl bg-slate-900 border border-slate-800 hover:border-slate-700 transition-colors">
  <div class="text-[11px] uppercase tracking-wider text-slate-500">Active Actors</div>
  <div class="text-3xl font-semibold text-cyan-300 mt-1">{{.active_actors}}</div>
  <div class="text-[11px] text-slate-500 mt-1">correlated across rotating IPs</div>
</div>
<div class="p-4 rounded-xl bg-slate-900 border border-slate-800 hover:border-slate-700 transition-colors">
  <div class="text-[11px] uppercase tracking-wider text-slate-500">Rotating Proxy Clusters Caught</div>
  <div class="text-3xl font-semibold text-amber-300 mt-1">{{.proxy_clusters}}</div>
  <div class="text-[11px] text-slate-500 mt-1">≥3 IPs sharing one ActorKey / 5 min</div>
</div>
<div class="p-4 rounded-xl bg-slate-900 border border-slate-800 hover:border-slate-700 transition-colors">
  <div class="text-[11px] uppercase tracking-wider text-slate-500">Honeypot Trapped Sessions</div>
  <div class="text-3xl font-semibold text-fuchsia-300 mt-1">{{.honeypot_trapped}}</div>
  <div class="text-[11px] text-slate-500 mt-1">actors routed to the decoy surface</div>
</div>
<div class="p-4 rounded-xl bg-slate-900 border border-slate-800 hover:border-slate-700 transition-colors">
  <div class="text-[11px] uppercase tracking-wider text-slate-500">Canary Alerts</div>
  <div class="text-3xl font-semibold text-rose-300 mt-1">{{.canary_alerts}}</div>
  <div class="text-[11px] text-slate-500 mt-1">credential hits on the honeypot</div>
</div>
`))

// ── threat radar rows ─────────────────────────────────────────────────────

var radarTmpl = template.Must(template.New("radar").Funcs(template.FuncMap{
	"riskBadge":   riskBadge,
	"actionBadge": actionBadge,
	"ago":         formatAgo,
}).Parse(`
{{if .}}{{range .}}
<tr class="border-t border-slate-800/70 hover:bg-slate-900/70 cursor-pointer transition-colors" onclick="showActor('{{.Key}}')">
  <td class="px-4 py-3">
    <div class="font-mono text-xs text-cyan-300">{{printf "%.16s" .Key}}…</div>
    {{if .Suppressed}}<span class="inline-flex items-center gap-1 mt-0.5 px-1.5 py-0.5 rounded text-[9px] font-semibold bg-emerald-500/10 text-emerald-300 border border-emerald-500/30" title="Suppressed by suppression rule: {{.SuppressionLabel}} — authorized red-team drill; correlation and evidence still recorded, external alerts muted">🔇 SUPPRESSED</span>{{end}}
    <div class="text-[10px] text-slate-600 mt-0.5">click for forensic timeline</div>
  </td>
  <td class="px-4 py-3">{{riskBadge .Score}}</td>
  <td class="px-4 py-3">
    <span class="font-mono text-xs {{if ge (len .IPs) 3}}text-amber-300{{else}}text-slate-300{{end}}">{{len .IPs}}</span>
    <span class="text-[10px] text-slate-600 ml-1">IPs</span>
  </td>
  <td class="px-4 py-3 font-mono text-xs text-slate-400 max-w-[240px] truncate" title="{{.TopPath}}">{{if .TopPath}}{{.TopPath}}{{else}}—{{end}}</td>
  <td class="px-4 py-3">{{actionBadge .Status}}</td>
  <td class="px-4 py-3 text-xs text-slate-400 whitespace-nowrap">{{ago .LastSeen}}</td>
</tr>
{{end}}{{else}}
<tr><td colspan="6" class="px-4 py-10 text-center text-slate-500 text-sm">
  no actors match — waiting for ingestion…
</td></tr>
{{end}}`))

// ── forensic actor detail (slide-over) ────────────────────────────────────

// MutationGroup groups captured payload mutations per route for diffing.
type MutationGroup struct {
	Route   string
	Samples []DiffSample
}

// DiffSample pairs a mutation sample with the previous payload on the same
// route ("" for the first sample), enabling visual diffs.
type DiffSample struct {
	correlator.MutationSample
	PrevPayload string
}

type detailViewData struct {
	ID       string
	Detail   correlator.SessionDetail
	BundleID string
	Groups   []MutationGroup
}

var detailV1Tmpl = template.Must(template.New("detail-v1").Funcs(template.FuncMap{
	"riskBadge":   riskBadge,
	"actionBadge": actionBadge,
	"phaseBadge":  phaseBadge,
	"classBadge":  classBadge,
	"fmtDelta":    fmtDelta,
	"payloadDiff": payloadDiff,
	"curlFor":     curlFor,
	"ts": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.UTC().Format("15:04:05.000")
	},
}).Parse(`
<div class="space-y-6">
  <!-- header -->
  <div class="p-4 rounded-xl bg-slate-950 border border-slate-800">
    <div class="flex items-start justify-between gap-3">
      <div class="min-w-0">
        <div class="font-mono text-xs text-cyan-300 break-all" title="{{.Detail.Actor.Key}}">{{.Detail.Actor.Key}}</div>
        <div class="mt-2 flex flex-wrap items-center gap-2">
          {{riskBadge .Detail.Actor.Score}}
          {{actionBadge .Detail.Actor.Status}}
          {{if .Detail.Actor.Confirmed}}<span class="px-2 py-0.5 rounded-full text-[10px] font-medium bg-fuchsia-500/15 text-fuchsia-300 border border-fuchsia-500/30">⚡ canary-confirmed</span>{{end}}
          {{if .Detail.Actor.Suppressed}}<span class="px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/10 text-emerald-300 border border-emerald-500/30" title="Authorized red-team suppression — evidence recorded, external alerts muted">🔇 SUPPRESSED · {{.Detail.Actor.SuppressionLabel}}</span>{{end}}
        </div>
      </div>
      <div class="text-right shrink-0">
        <div class="text-3xl font-semibold {{if ge .Detail.Actor.Score 75}}text-rose-300{{else}}text-slate-200{{end}}">{{.Detail.Actor.Score}}</div>
        <div class="text-[10px] text-slate-500 uppercase tracking-wider">risk / 100</div>
      </div>
    </div>
    <dl class="grid grid-cols-2 md:grid-cols-4 gap-3 mt-4 text-xs">
      <div><dt class="text-slate-500">Linked proxy IPs</dt><dd class="text-slate-200 font-mono mt-0.5">{{len .Detail.Actor.IPs}}</dd></div>
      <div><dt class="text-slate-500">Requests observed</dt><dd class="text-slate-200 font-mono mt-0.5">{{.Detail.Actor.EventCount}}</dd></div>
      <div><dt class="text-slate-500">First seen</dt><dd class="text-slate-200 mt-0.5">{{ts .Detail.Actor.FirstSeen}}</dd></div>
      <div><dt class="text-slate-500">Top target path</dt><dd class="text-slate-200 font-mono mt-0.5 truncate" title="{{.Detail.TopPath}}">{{if .Detail.TopPath}}{{.Detail.TopPath}}{{else}}—{{end}}</dd></div>
    </dl>
    {{if .Detail.Actor.IPs}}
    <div class="mt-3 flex flex-wrap gap-1">
      {{range .Detail.Actor.IPs}}<span class="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-slate-300">{{.}}</span>{{end}}
    </div>
    {{end}}
  </div>

  <!-- manual override -->
  <div class="flex flex-wrap items-center gap-2">
    <span class="text-[11px] uppercase tracking-wider text-slate-500 mr-1">Manual override:</span>
    <button onclick="actActor('{{.ID}}','block')" class="px-3 py-1.5 rounded-lg text-xs font-medium bg-rose-500/15 text-rose-300 border border-rose-500/30 hover:bg-rose-500/25 transition-colors">⛔ Block</button>
    <button onclick="actActor('{{.ID}}','honeypot')" class="px-3 py-1.5 rounded-lg text-xs font-medium bg-fuchsia-500/15 text-fuchsia-300 border border-fuchsia-500/30 hover:bg-fuchsia-500/25 transition-colors">🍯 Honeypot</button>
    <button onclick="actActor('{{.ID}}','clear')" class="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-700/40 text-slate-300 border border-slate-600 hover:bg-slate-700/70 transition-colors">✓ Clear</button>
    <span id="action-status" class="text-xs text-slate-500"></span>
  </div>

  <!-- score breakdown -->
  {{if .Detail.Actor.Factors}}
  <div>
    <h4 class="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">Behavioral score breakdown</h4>
    <ul class="space-y-1.5">
      {{range .Detail.Actor.Factors}}
      <li class="flex items-center justify-between gap-3 p-2.5 rounded-lg bg-slate-950 border border-slate-800">
        <div class="min-w-0">
          <div class="text-xs font-medium text-slate-200">{{.Name}}</div>
          <div class="text-[11px] text-slate-500 truncate" title="{{.Detail}}">{{.Detail}}</div>
        </div>
        <div class="text-xs font-mono text-cyan-300 shrink-0">+{{.Points}}</div>
      </li>
      {{end}}
    </ul>
  </div>
  {{end}}

  <!-- forensic timeline -->
  <div>
    <h4 class="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
      Forensic timeline <span class="text-slate-600 normal-case">— probe → pause → pivot</span>
    </h4>
    {{if .Detail.Timeline}}
    <div class="overflow-x-auto rounded-lg border border-slate-800">
      <table class="w-full text-xs">
        <thead class="bg-slate-950 text-slate-500 text-[10px] uppercase tracking-wider">
          <tr>
            <th class="text-left px-3 py-2">#</th>
            <th class="text-left px-3 py-2">Time (UTC)</th>
            <th class="text-left px-3 py-2">Δ latency</th>
            <th class="text-left px-3 py-2">Source IP</th>
            <th class="text-left px-3 py-2">Request</th>
            <th class="text-left px-3 py-2">Phase</th>
            <th class="text-left px-3 py-2">Payload</th>
          </tr>
        </thead>
        <tbody>
          {{range .Detail.Timeline}}
          <tr class="border-t border-slate-800/60 align-top">
            <td class="px-3 py-2 text-slate-600 font-mono">{{.Seq}}</td>
            <td class="px-3 py-2 text-slate-400 font-mono whitespace-nowrap">{{ts .At}}</td>
            <td class="px-3 py-2 whitespace-nowrap">{{fmtDelta .DeltaMS}}</td>
            <td class="px-3 py-2 font-mono text-slate-400">{{.SourceIP}}</td>
            <td class="px-3 py-2 font-mono text-slate-300 break-all">
              {{.Method}} {{.Path}}{{if .Query}}?{{.Query}}{{end}}
              {{if .StatusCode}}<span class="text-slate-600">→ {{.StatusCode}}</span>{{end}}
            </td>
            <td class="px-3 py-2 whitespace-nowrap">
              {{phaseBadge .Phase}}
              {{range .Classes}}{{classBadge .}}{{end}}
              {{if .Suppressed}}<span class="ml-1 text-[9px] text-emerald-400" title="Red-team drill traffic ({{.SuppressionLabel}}) — alerts muted">🔇</span>{{end}}
            </td>
            <td class="px-3 py-2 font-mono text-[11px] text-slate-400 max-w-[260px] break-all">
              {{if .Payload}}{{.Payload}}{{else}}—{{end}}
              <button type="button" onclick="mgCopyCurl(this)" data-replay="{{curlFor .}}"
                      class="ml-1 px-1.5 py-0.5 rounded text-[9px] border border-slate-700 text-slate-400 hover:text-cyan-300 hover:border-cyan-500/40 transition-colors whitespace-nowrap"
                      title="Copy this request as cURL — inspect or safely replay the exact probe against an isolated target">⧉ cURL</button>
            </td>
          </tr>
          {{end}}
        </tbody>
      </table>
    </div>
    {{else}}
    <p class="text-slate-500 text-xs">no timeline events captured</p>
    {{end}}
  </div>

  <!-- payload mutation diffs -->
  {{if .Groups}}
  <div>
    <h4 class="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
      Payload mutation diffs <span class="text-slate-600 normal-case">— escalating exploit chain per route</span>
    </h4>
    <div class="space-y-3">
      {{range .Groups}}
      <div class="p-3 rounded-lg bg-slate-950 border border-slate-800">
        <div class="font-mono text-xs text-slate-300 mb-2">{{.Route}}</div>
        {{range .Samples}}
        <div class="mb-2 last:mb-0">
          <div class="flex items-center gap-2 mb-1">
            <span class="text-[10px] text-slate-500 font-mono">{{ts .At}}</span>
            {{range .Classes}}{{classBadge .}}{{end}}
          </div>
          {{if .PrevPayload}}
          <div class="font-mono text-[11px] rounded bg-slate-900/60 p-2 space-y-1">{{payloadDiff .PrevPayload .Payload}}</div>
          {{else}}
          <div class="font-mono text-[11px] rounded bg-slate-900/60 p-2 text-slate-300 break-all">{{.Payload}}</div>
          {{end}}
        </div>
        {{end}}
      </div>
      {{end}}
    </div>
  </div>
  {{end}}

  <!-- evidence bundle -->
  <div class="flex flex-wrap items-center gap-3 pt-2 border-t border-slate-800">
    {{if .BundleID}}
    <a href="/api/v1/actors/{{.ID}}/bundle" download
       class="px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/25 transition-colors">
      ⬇ Download signed JSON evidence bundle
    </a>
    <span class="text-[10px] text-slate-500 font-mono" title="SHA-256 integrity hash is embedded in the bundle">bundle {{printf "%.12s" .BundleID}}… · SHA-256 sealed</span>
    {{else}}
    <span class="text-xs text-slate-500">no evidence bundle yet — one is sealed when the actor crosses the detection threshold</span>
    {{end}}
    <a href="/api/v1/export/stix/{{.ID}}"
       class="px-4 py-2 rounded-lg text-xs font-semibold bg-violet-500/15 text-violet-300 border border-violet-500/30 hover:bg-violet-500/25 transition-colors">
      ⬇ Export STIX 2.1 IOC bundle
    </a>
  </div>
</div>
`))

// factorsTmpl renders the telemetry summary bar: one chip per detection
// factor with the number of live actors carrying it.
var factorsTmpl = template.Must(template.New("factors").Parse(`
<div class="flex flex-wrap items-center gap-2">
  <span class="text-[11px] uppercase tracking-wider text-slate-500 mr-1">Telemetry — factor hits across {{.total}} actor(s)</span>
  {{range .chips}}
  <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900 border border-slate-800 text-xs text-slate-300">
    <span class="w-2 h-2 rounded-full {{.Color}}"></span>{{.Name}}
    <b class="text-slate-100 font-mono">{{.Count}}</b>
  </span>
  {{end}}
</div>
`))

// ── badge / formatting helpers ────────────────────────────────────────────

// formatAgo renders a relative "last seen" timestamp. Zero times render as an
// em dash; NEGATIVE durations (clock skew, future-dated synthetic logs) are
// clamped to "just now" so the UI never shows ages like "-5192s ago".
func formatAgo(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	d := time.Since(t)
	if d < 0 {
		return "just now"
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

func riskBadge(score int) template.HTML {
	tone, label := "low", "LOW"
	switch {
	case score >= 75:
		tone, label = "high", "HIGH"
	case score >= 40:
		tone, label = "medium", "MED"
	}
	styles := map[string]string{
		"high":   "bg-rose-500/15 text-rose-300 border-rose-500/40",
		"medium": "bg-amber-500/15 text-amber-300 border-amber-500/40",
		"low":    "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
	}
	return template.HTML(
		`<span class="px-2 py-0.5 rounded-full text-[10px] font-semibold border ` + styles[tone] + `">` +
			label + ` · ` + fmt.Sprintf("%d", score) + `/100</span>`)
}

func actionBadge(status string) template.HTML {
	switch status {
	case model.StatusBlocked:
		return template.HTML(`<span class="px-2 py-0.5 rounded-full text-[10px] font-semibold border bg-rose-500/15 text-rose-300 border-rose-500/40">BLOCKED</span>`)
	case model.StatusHoneypot:
		return template.HTML(`<span class="px-2 py-0.5 rounded-full text-[10px] font-semibold border bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30">HONEYPOT</span>`)
	default:
		return template.HTML(`<span class="px-2 py-0.5 rounded-full text-[10px] font-semibold border bg-slate-700/40 text-slate-300 border-slate-600">MONITOR</span>`)
	}
}

func phaseBadge(phase string) template.HTML {
	styles := map[string]string{
		correlator.PhaseProbe:  "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
		correlator.PhaseRecon:  "bg-violet-500/15 text-violet-300 border-violet-500/30",
		correlator.PhasePivot:  "bg-rose-500/15 text-rose-300 border-rose-500/30",
		correlator.PhaseRepeat: "bg-slate-700/40 text-slate-300 border-slate-600",
		correlator.PhaseTrap:   "bg-fuchsia-500/15 text-fuchsia-300 border-fuchsia-500/30",
	}
	style, ok := styles[phase]
	if !ok {
		style = "bg-slate-700/40 text-slate-300 border-slate-600"
	}
	return template.HTML(`<span class="px-1.5 py-0.5 rounded text-[10px] font-medium border ` +
		style + `">` + template.HTMLEscapeString(phase) + `</span>`)
}

func classBadge(class string) template.HTML {
	styles := map[string]string{
		"sqli":      "bg-rose-500/15 text-rose-300 border-rose-500/30",
		"ssti":      "bg-amber-500/15 text-amber-300 border-amber-500/30",
		"ssrf":      "bg-orange-500/15 text-orange-300 border-orange-500/30",
		"traversal": "bg-yellow-500/15 text-yellow-300 border-yellow-500/30",
	}
	style, ok := styles[class]
	if !ok {
		style = "bg-slate-700/40 text-slate-300 border-slate-600"
	}
	return template.HTML(`<span class="ml-1 px-1.5 py-0.5 rounded text-[9px] font-mono border ` +
		style + `">` + template.HTMLEscapeString(class) + `</span>`)
}

// fmtDelta renders the inter-request latency delta. Gaps inside the
// LLM-inference cadence band (2s–15s) are highlighted as annotated pauses.
func fmtDelta(ms int64) template.HTML {
	if ms <= 0 {
		return template.HTML(`<span class="text-slate-600">—</span>`)
	}
	var label string
	if ms < 1000 {
		label = fmt.Sprintf("+%dms", ms)
	} else {
		label = fmt.Sprintf("+%.1fs", float64(ms)/1000)
	}
	if ms >= 2000 && ms <= 15000 {
		return template.HTML(`<span class="text-amber-300" title="LLM inference cadence band (2s–15s)">⏸ ` +
			label + `</span>`)
	}
	return template.HTML(`<span class="text-slate-500">` + label + `</span>`)
}

// payloadDiff renders a two-line visual diff between the previous and current
// payload on a route: the common prefix/suffix stay neutral, the changed
// middle is struck through (removed) and highlighted (added).
func payloadDiff(prev, curr string) template.HTML {
	esc := template.HTMLEscapeString
	if prev == "" {
		return template.HTML(`<div class="text-emerald-300 break-all">` + esc(curr) + `</div>`)
	}
	p := 0
	for p < len(prev) && p < len(curr) && prev[p] == curr[p] {
		p++
	}
	s := 0
	for s < len(prev)-p && s < len(curr)-p && prev[len(prev)-1-s] == curr[len(curr)-1-s] {
		s++
	}
	prefix := prev[:p]
	suffix := prev[len(prev)-s:]
	prevMid := prev[p : len(prev)-s]
	currMid := curr[p : len(curr)-s]

	// Identical payloads: render plainly, no highlight spans.
	if prevMid == "" && currMid == "" {
		return template.HTML(`<div class="text-slate-400 break-all">` +
			esc(prefix+suffix) + `</div>`)
	}

	return template.HTML(
		`<div class="text-slate-500 break-all">` + esc(prefix) +
			`<span class="bg-rose-500/15 text-rose-300 line-through rounded px-0.5">` + esc(prevMid) + `</span>` +
			esc(suffix) + `</div>` +
			`<div class="text-slate-300 break-all">` + esc(prefix) +
			`<span class="bg-emerald-500/15 text-emerald-300 rounded px-0.5">` + esc(currMid) + `</span>` +
			esc(suffix) + `</div>`)
}

// curlFor renders a recorded timeline event as a "Copy as cURL" command for
// forensic triage. The host is a TARGET placeholder (access logs don't carry
// it); the original User-Agent and X-Forwarded-For are preserved so analysts
// can inspect or safely replay the exact AI probe against an isolated target.
func curlFor(t correlator.TimelineEntry) string {
	url := "https://TARGET" + t.Path
	if t.Query != "" {
		url += "?" + t.Query
	}
	parts := []string{"curl -sS -X " + shellQuote(t.Method) + " " + shellQuote(url)}
	if t.UserAgent != "" {
		parts = append(parts, "-H "+shellQuote("User-Agent: "+t.UserAgent))
	}
	if t.SourceIP != "" {
		parts = append(parts, "-H "+shellQuote("X-Forwarded-For: "+t.SourceIP))
	}
	parts = append(parts, "-H "+shellQuote("Accept: */*"))
	return strings.Join(parts, " \\\n  ")
}

// shellQuote single-quotes a value for POSIX shells.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// groupMutations groups captured mutation samples per route (order of first
// appearance), pairing each sample with the previous payload on that route.
func groupMutations(samples []correlator.MutationSample) []MutationGroup {
	var order []string
	byRoute := map[string][]DiffSample{}
	prevByRoute := map[string]string{}
	for _, sm := range samples {
		if _, ok := byRoute[sm.Route]; !ok {
			order = append(order, sm.Route)
		}
		byRoute[sm.Route] = append(byRoute[sm.Route], DiffSample{
			MutationSample: sm,
			PrevPayload:    prevByRoute[sm.Route],
		})
		prevByRoute[sm.Route] = sm.Payload
	}
	groups := make([]MutationGroup, 0, len(order))
	for _, route := range order {
		groups = append(groups, MutationGroup{Route: route, Samples: byRoute[route]})
	}
	return groups
}
