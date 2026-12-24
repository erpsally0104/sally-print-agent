package main

import (
	"html/template"
	"net/http"
	"runtime"
	"strings"
)

/*
The status page stands in for a tray icon.

A native tray needs cgo, and cgo costs the single-command cross-compile that
lets one machine build Windows and both macOS architectures. A page served by
the agent itself answers the same questions — is it running, what can it see,
how do I stop it — with no platform UI code at all, and it is also the one place
a support call can be pointed at.

It is rendered server-side rather than fetched by script so the page works with
no CORS involvement and shows the token without an extra endpoint that could be
reached from elsewhere.
*/

type statusView struct {
	Version        string
	Port           int
	Origin         string
	MachineID      string
	Token          string
	ConfigPath     string
	LogPath        string
	Platform       string
	Printers       []Printer
	CanPrint       bool
	Autostart      AutostartState
	AutostartStale bool
	CurrentExe     string
	PrinterErr     string
	CopiesNote     string
	LabelMedia     bool
	LabelNote      string
	Origins        []string
	CSRF           string
	Scan           scanCard
}

// noFraming tells the browser never to show a response inside another
// page's frame. A framed status page would let the framing site steer
// clicks onto its buttons (clickjacking), and those buttons drive the
// scanner controls and Quit through the page's own script. The CSP carries
// only frame-ancestors, so the page's inline style and script still run.
func noFraming(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
}

// framed reports a request a browser made to fill a frame. Older browsers
// that ignore frame-ancestors still send Sec-Fetch-Dest.
func framed(r *http.Request) bool {
	switch strings.ToLower(r.Header.Get("Sec-Fetch-Dest")) {
	case "iframe", "frame", "embed", "object":
		return true
	}
	return false
}

func (s *server) handleStatusPage(w http.ResponseWriter, r *http.Request) {
	// ServeMux's "/" matches everything; anything else is genuinely absent.
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	noFraming(w)
	if framed(r) {
		writeJSONError(w, http.StatusForbidden, "open this page in its own tab")
		return
	}
	// A web page must not be able to read this — it carries the token.
	if origin := r.Header.Get("Origin"); origin != "" && origin != s.selfOrigin() {
		writeJSONError(w, http.StatusForbidden, "not available to web pages")
		return
	}
	// Nor a page that reached 127.0.0.1 under its own name (DNS rebinding):
	// the page now carries the scanner controls' token too.
	if !s.hostAllowed(r.Host) {
		writeJSONError(w, http.StatusForbidden, "open this page at "+s.selfOrigin())
		return
	}

	view := statusView{
		Version:    s.version,
		Port:       s.port,
		Origin:     s.selfOrigin(),
		MachineID:  s.cfg.MachineID,
		Token:      s.cfg.Token,
		ConfigPath: s.configPath,
		LogPath:    s.logPath,
		Platform:   runtime.GOOS + "/" + runtime.GOARCH,
		CanPrint:   s.canPrint(),
		CopiesNote: copiesNote(),
		LabelMedia: s.labelMedia(),
		LabelNote:  labelNote(s.cfg),
		Origins:    s.cfg.AllowedOrigins,
		CSRF:       s.csrf,
		Scan:       s.scanCard(),
	}
	if auto, err := autostartState(); err == nil {
		view.Autostart = auto
		if exe, exeErr := currentExecutable(); exeErr == nil {
			view.CurrentExe = exe
			view.AutostartStale = auto.Stale(exe)
		}
	}
	if list, err := s.printers(); err != nil {
		view.PrinterErr = err.Error()
	} else {
		view.Printers = list
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if err := statusTemplate.Execute(w, view); err != nil {
		s.logf("rendering the status page failed: %v", err)
	}
}

// html/template escapes every interpolation, so a printer name containing
// markup cannot inject anything into this page.
var statusTemplate = template.Must(template.New("status").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sally Desktop: printing and scanning</title>
<meta name="sally-csrf" content="{{.CSRF}}">
<style>
  :root { color-scheme: light dark; --fg:#111827; --muted:#6b7280; --bg:#f9fafb; --card:#ffffff; --line:#e5e7eb; --ok:#047857; --warn:#b45309; }
  @media (prefers-color-scheme: dark) {
    :root { --fg:#e5e7eb; --muted:#9ca3af; --bg:#0b0f19; --card:#111827; --line:#1f2937; --ok:#34d399; --warn:#fbbf24; }
  }
  * { box-sizing: border-box; }
  body { margin:0; padding:32px 20px; background:var(--bg); color:var(--fg);
         font:14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; }
  .wrap { max-width: 640px; margin: 0 auto; }
  h1 { font-size:20px; margin:0 0 4px; }
  .sub { color:var(--muted); margin:0 0 24px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:18px 20px; margin-bottom:16px; }
  h2 { font-size:13px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); margin:0 0 12px; font-weight:600; }
  dl { display:grid; grid-template-columns:auto 1fr; gap:6px 16px; margin:0; }
  dt { color:var(--muted); }
  dd { margin:0; word-break:break-all; font-variant-numeric:tabular-nums; }
  ul { margin:0; padding-left:18px; }
  li { margin:2px 0; }
  .tag { display:inline-block; font-size:11px; padding:1px 6px; border-radius:99px; background:var(--line); color:var(--muted); margin-left:6px; }
  .ok { color:var(--ok); font-weight:600; }
  .warn { color:var(--warn); }
  a { color:var(--ok); }
  code { font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; }
  button { font:inherit; padding:8px 16px; border-radius:8px; border:1px solid var(--line);
           background:transparent; color:var(--fg); cursor:pointer; }
  button:hover { background:var(--line); }
  .note { color:var(--muted); font-size:12px; margin-top:10px; }
  .files { font-size:13px; color:var(--muted); margin:0; }
  .company { font-size:22px; font-weight:600; margin:0 0 4px; }
  .receipt { font-size:17px; font-weight:600; color:var(--ok); margin:12px 0 2px; }
  .problem { color:var(--warn); font-weight:600; margin:12px 0 2px; }
  .bar { height:6px; border-radius:3px; background:var(--line); overflow:hidden; margin:8px 0 4px; }
  .bar > span { display:block; height:100%; background:var(--ok); }
  .dot { display:inline-block; width:9px; height:9px; border-radius:50%; margin-right:6px; background:var(--muted); vertical-align:middle; }
  .dot.ok { background:var(--ok); } .dot.warn { background:var(--warn); }
  .row { display:flex; flex-wrap:wrap; gap:8px; margin-top:12px; }
  .code { font:600 22px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; letter-spacing:.08em; }
  input[type=text] { font:inherit; padding:7px 10px; border-radius:8px; border:1px solid var(--line); background:transparent; color:var(--fg); min-width:0; flex:1 1 180px; }
  label { display:flex; gap:8px; align-items:center; margin:6px 0; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Sally Desktop <span class="tag">v{{.Version}}</span></h1>
  <p class="sub"><span class="ok">Running</span> on {{.Origin}} &middot; {{.Platform}}</p>


  <div class="card" id="scanner-card">
    <h2>Scanner</h2>
    {{with .Scan}}
    {{if not .Available}}
      <p class="warn">{{.Unavailable}}</p>
    {{else}}
      {{if .Paired}}
        <p class="files">Files into</p>
        <p class="company">{{.CompanyName}}</p>
        {{if .ConnectedLine}}<p class="files">{{.ConnectedLine}}</p>{{end}}
        <p class="note">{{.TodayLine}} &middot; <a href="{{.SignedCopiesURL}}" target="_blank" rel="noopener noreferrer">Open Signed copies</a></p>
      {{else}}
        <p class="company">Not connected to Sally</p>
        {{with .Pairing}}
          {{if .UserCode}}
            <p>In Sally, approve this PC with the code <span class="code">{{.UserCode}}</span></p>
            <p class="note">The page should have opened in your browser. If not, open <code>{{.URL}}</code>.</p>
          {{else if .Waiting}}<p class="note">Asking Sally for a code&hellip;</p>{{end}}
          {{if .Err}}<p class="warn">{{.Err}}</p>{{end}}
        {{end}}
        {{if .ShowConnect}}
          <div class="row"><button type="button" data-post="/scan/connect">Connect to Sally</button></div>
          <p class="note">Scanned pages are kept safe on this PC until it is connected.</p>
        {{end}}
      {{end}}
      {{if .Denied}}<p class="warn">{{.Denied}}</p>{{end}}

      {{if .Receipt}}
        <p class="receipt">{{.Receipt}}</p>
        <p class="note">{{.ReceiptWhen}} &middot; You can take the paper out.</p>
      {{end}}
      {{if .Problem}}<p class="problem">{{.Problem}}</p>{{end}}
      {{if .Stopped}}
        <p class="problem" id="stopped-line">{{.Stopped}}</p>
        {{if .StoppedLine}}<p class="note">{{.StoppedLine}}</p>{{end}}
      {{end}}
      {{if .HoldLine}}<p class="warn">{{.HoldLine}}</p>{{end}}
      {{range .RefusedRows}}<p class="problem">{{.}}</p>{{end}}
      {{if .HeldLine}}<p class="note">{{.HeldLine}}</p>{{end}}
      {{if .SendingLine}}
        {{if .SendingTotal}}<div class="bar"><span style="width:{{.SendingPct}}%"></span></div>{{end}}
        <p class="note">{{.SendingLine}}</p>
      {{end}}
      {{if .Offline}}<p class="note">{{.Offline}} Pages stay safe on this PC and go up when the internet is back.</p>{{end}}

      <p style="margin-top:14px"><span class="dot {{.Dot}}"></span><span id="scan-line">{{.ScannerLine}}</span></p>
      <p class="note">{{.AutoLine}}</p>

      {{if .Paused}}
        <p class="warn">{{.PausedLine}}</p>
        <div class="row">
          <button type="button" data-post="/scan/resume">Resume</button>
          <button type="button" data-post="/scan/now">Scan it now</button>
          {{if .ScanRunning}}<button type="button" id="stop-pile" data-post="/scan/stop" data-job="{{.JobID}}">Stop this pile</button>{{end}}
        </div>
      {{else}}
        <div class="row">
          <button type="button" data-post="/scan/now">Scan now</button>
          <button type="button" data-post="/scan/pause" data-minutes="15">Pause 15 min</button>
          <button type="button" data-post="/scan/pause" data-minutes="60">Pause 1 hour</button>
          <button type="button" data-post="/scan/pause" data-minutes="0">Pause until resumed</button>
          {{if .ScanRunning}}<button type="button" id="stop-pile" data-post="/scan/stop" data-job="{{.JobID}}">Stop this pile</button>{{end}}
        </div>
      {{end}}
      {{if .ScanRunning}}<p class="note" id="stop-note" hidden>Press again to stop. The sheets already scanned are kept.</p>{{end}}
      {{if .PendingLine}}<p class="note">{{.PendingLine}}</p>{{end}}

      {{if .Rows}}
        <h2 style="margin-top:18px">Stacks</h2>
        <ul>{{range .Rows}}<li>{{.}}</li>{{end}}</ul>
      {{end}}

      <h2 style="margin-top:18px">On this PC</h2>
      <label><input type="checkbox" data-toggle="/scan/sounds" {{if .SoundsOn}}checked{{end}}> Play sounds</label>
      <label><input type="checkbox" data-toggle="/scan/keep" {{if .KeepCopies}}checked{{end}}> Keep a copy of each page for 7 days after Sally has it</label>
      <h2 style="margin-top:18px">Scanners</h2>
      <form id="scanner-pick">
        <label><input type="radio" name="scanner" value="" {{if .AutoChosen}}checked{{end}}> Automatic: the USB scanner first, then the address below, then the first network scanner found. It keeps that one until it stops answering.</label>
        {{range .ScannerRows}}
          <label><input type="radio" name="scanner" value="{{.ID}}" {{if .Checked}}checked{{end}}> {{.Name}}{{if .Tags}} <span class="tag">{{.Tags}}</span>{{end}}</label>
        {{else}}
          <p class="note">No scanner found yet. Connect one by USB, or add a network scanner by its address below.</p>
        {{end}}
        <div class="row">
          <button type="submit">Use this scanner</button>
          <button type="button" id="scanner-look">Look again</button>
        </div>
      </form>
      {{if .ChosenLine}}<p class="note">{{.ChosenLine}}</p>{{end}}
      <p class="note" style="margin-top:12px">Add a network scanner by its address</p>
      <form class="row" id="scanner-address">
        <input type="text" name="address" aria-label="Add a network scanner by its address" placeholder="Network scanner IP, e.g. 192.168.1.20" value="{{.ScannerAddress}}" autocomplete="off">
        <button type="submit">Add this address</button>
      </form>
      <p class="note">A scanner on USB is found by itself; network scanners usually are too. Type an address only if yours is not.
      Pages waiting to go up are kept in <code>{{.OutboxDir}}</code>{{if .Encrypted}}, encrypted for your Windows account{{else}}, readable only by your user account{{end}}.</p>
    {{end}}
    {{end}}
  </div>
  {{with .Scan}}{{if .Available}}
  <div class="card" id="folder-card">
    <h2>Watched folder</h2>
    {{if .WatchedFolder}}
      <p>Watching <code>{{.WatchedFolder}}</code></p>
      <p class="note">{{.FolderLine}}</p>
    {{else}}
      <p class="note">Choose the folder your scanner&rsquo;s own software saves into. Each PDF or picture (JPEG, PNG, TIFF) saved there goes to Sally once it has finished saving, then moves to the <code>Sent to Sally</code> folder inside it. A folder dropped in goes as one stack.</p>
    {{end}}
    {{if .FolderError}}<p class="warn">{{if .FolderErrorWhen}}{{.FolderErrorWhen}} &middot; {{end}}{{.FolderError}}</p>{{end}}
    <form class="row" id="watched-folder">
      <input type="text" name="path" placeholder="Full path, e.g. C:\Users\you\Documents\Scans" value="{{.WatchedFolder}}" autocomplete="off">
      <button type="submit">Watch this folder</button>
      {{if .WatchedFolder}}<button type="button" id="folder-clear">Clear</button>{{end}}
    </form>
    <p class="note">Files are kept safe on this PC first, like scanned pages, and sent with this PC&rsquo;s connection to Sally.</p>
  </div>
  {{end}}{{end}}
  <div class="card">
    <h2>Printers</h2>
    {{if .PrinterErr}}
      <p class="warn">Could not read the printer list: {{.PrinterErr}}</p>
    {{else if .Printers}}
      <ul>
        {{range .Printers}}<li>{{.Name}}{{if .IsDefault}} <span class="tag">default</span>{{end}}</li>{{end}}
      </ul>
      {{if .CanPrint}}<p class="note">{{.CopiesNote}}</p>
      {{else}}<p class="warn">No PDF print helper is installed, so Sally will keep using your browser&rsquo;s print dialog. Reinstall the agent to add it.</p>{{end}}
    {{else}}
      <p class="warn">No printers are installed on this machine.</p>
    {{end}}
  </div>

  <div class="card" id="labels-card">
    <h2>Labels</h2>
    {{if .LabelMedia}}
      <p>Barcode labels from Sally print through Sally Desktop at their actual size: roll labels on a label printer, and A4 label sheets on any printer.</p>
      <p class="note">{{.LabelNote}}</p>
    {{else}}
      <p class="warn">{{.LabelNote}}</p>
    {{end}}
    <p class="note">Which printer takes roll labels and which takes label sheets is chosen in Sally, under Settings &rarr; Barcodes &amp; Labels, for each computer. The two-label test there (&ldquo;Test with labels A and B&rdquo;) prints label A as the printer turns it and label B never turned; the one that comes out straight tells Sally how to send labels to that printer.</p>
  </div>

  <div class="card">
    <h2>Allowed websites</h2>
    <ul>{{range .Origins}}<li><code>{{.}}</code></li>{{end}}</ul>
    <p class="note">Only these can see your printers or send a job. Everything else is refused.</p>
  </div>

  <div class="card">
    <h2>Details</h2>
    <dl>
      <dt>Machine ID</dt><dd><code>{{.MachineID}}</code></dd>
      <dt>Token</dt><dd><code>{{.Token}}</code></dd>
      <dt>Config</dt><dd><code>{{.ConfigPath}}</code></dd>
      <dt>Log</dt><dd><code>{{.LogPath}}</code></dd>
    </dl>
    <p class="note">Sally receives the token automatically. You never need to copy it &mdash; it is shown only for support.</p>
  </div>

  <div class="card">
    <h2>Start at login</h2>
    {{if .Autostart.Supported}}
      {{if .Autostart.Enabled}}
        <p><span class="ok">On</span> &mdash; the agent starts automatically when you sign in.</p>
        {{if .AutostartStale}}
          <p class="warn">But it is registered at a different location, so the copy that
          starts at login is not this one:</p>
          <dl>
            <dt>registered</dt><dd><code>{{.Autostart.RegisteredPath}}</code></dd>
            <dt>running</dt><dd><code>{{.CurrentExe}}</code></dd>
          </dl>
          <p class="note">Turn it off and on again here to register this copy.</p>
        {{end}}
        <button id="autostart" data-enable="false" type="button">Turn off</button>
      {{else}}
        <p><span class="warn">Off</span> &mdash; you will have to start the agent yourself
        after each restart, and printing falls back to your browser&rsquo;s print dialog
        until you do.</p>
        <button id="autostart" data-enable="true" type="button">Turn on</button>
      {{end}}
      <p class="note">Registered at <code>{{.Autostart.Location}}</code> for your user
      account only. No administrator rights needed, and nothing is installed
      machine-wide.</p>
    {{else}}
      <p class="note">Not supported on this platform.</p>
    {{end}}
  </div>

  <div class="card">
    <h2>Stop Sally Desktop</h2>
    <button id="quit" type="button">Quit</button>
    <p class="note">Printing falls back to your browser&rsquo;s print dialog, and scanning stops, until you start it again. It restarts at your next login.</p>
  </div>
</div>
<script>
  var auto = document.getElementById('autostart');
  if (auto) {
    auto.addEventListener('click', async function () {
      this.disabled = true;
      var enable = this.dataset.enable;
      try {
        var res = await fetch('/autostart?enable=' + enable, {
          method: 'POST', headers: { 'X-Sally-Local': '1' },
        });
        if (!res.ok) {
          var body = await res.json().catch(function () { return {}; });
          throw new Error(body.error || 'could not change the setting');
        }
        location.reload();
      } catch (e) {
        this.disabled = false;
        this.textContent = 'Failed \u2014 ' + e.message;
      }
    });
  }

  var csrf = document.querySelector('meta[name="sally-csrf"]').content;
  async function post(path, fields) {
    var res = await fetch(path, {
      method: 'POST',
      headers: { 'X-Sally-Local': '1', 'X-Sally-CSRF': csrf, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(fields || {}).toString(),
    });
    if (!res.ok) {
      var body = await res.json().catch(function () { return {}; });
      throw new Error(body.error || 'that did not work');
    }
  }
  // Stop this pile asks twice: the first click arms it as "Stop now" for
  // 5 seconds, the second posts the pile the page showed.
  var stopArmed = false;
  var stopNote = document.getElementById('stop-note');
  function disarm(b) {
    clearTimeout(b.disarmTimer);
    stopArmed = false;
    b.textContent = 'Stop this pile';
    if (stopNote) stopNote.hidden = true;
  }
  document.querySelectorAll('[data-post]').forEach(function (b) {
    b.addEventListener('click', async function () {
      var f = {};
      if (this.dataset.job !== undefined) {
        if (!stopArmed) {
          var self = this;
          stopArmed = true;
          this.textContent = 'Stop now';
          if (stopNote) stopNote.hidden = false;
          this.disarmTimer = setTimeout(function () { disarm(self); }, 5000);
          return;
        }
        disarm(this);
        f.job = this.dataset.job;
      }
      this.disabled = true;
      if (this.dataset.minutes) f.minutes = this.dataset.minutes;
      try { await post(this.dataset.post, f); location.reload(); }
      catch (e) { this.disabled = false; this.textContent = 'Failed \u2014 ' + e.message; }
    });
  });
  // The scanner choice: a pick not yet saved holds the page still.
  var pick = document.getElementById('scanner-pick');
  var pickDirty = false;
  if (pick) {
    pick.addEventListener('change', function () { pickDirty = true; });
    pick.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      var c = pick.querySelector('input[name=scanner]:checked');
      try { await post('/scan/select', { id: c ? c.value : '' }); pickDirty = false; location.reload(); }
      catch (e) { alert(e.message); }
    });
  }
  var look = document.getElementById('scanner-look');
  if (look) {
    look.addEventListener('click', async function () {
      this.disabled = true;
      try { await post('/scan/look', {}); this.textContent = 'Looking\u2026'; }
      catch (e) { this.disabled = false; alert(e.message); }
    });
  }
  document.querySelectorAll('[data-toggle]').forEach(function (c) {
    c.addEventListener('change', async function () {
      try { await post(this.dataset.toggle, { on: this.checked ? 'true' : 'false' }); }
      catch (e) { this.checked = !this.checked; alert(e.message); }
    });
  });
  var addr = document.getElementById('scanner-address');
  if (addr) {
    addr.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      try { await post('/scan/scanner', { address: this.address.value }); location.reload(); }
      catch (e) { alert(e.message); }
    });
  }
  var folder = document.getElementById('watched-folder');
  if (folder) {
    folder.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      try { await post('/scan/folder', { path: this.path.value }); location.reload(); }
      catch (e) { alert(e.message); }
    });
  }
  var folderClear = document.getElementById('folder-clear');
  if (folderClear) {
    folderClear.addEventListener('click', async function () {
      try { await post('/scan/folder', { path: '' }); location.reload(); }
      catch (e) { alert(e.message); }
    });
  }
  // The running pile's line and the Stop button's pile update in place on
  // every poll. The page reloads only when something else on the scanner
  // card changes, and never while someone is typing, picking a scanner or
  // has Stop armed.
  function holdStill() {
    var a = document.activeElement;
    if (a && a.tagName === 'INPUT' && a.type === 'text') return true;
    if (stopArmed || pickDirty) return true;
    return !!(pick && a && pick.contains(a));
  }
  var stamp = null;
  setInterval(async function () {
    try {
      var res = await fetch('/status.json', { headers: { 'X-Sally-Local': '1' } });
      if (!res.ok) return;
      var s = await res.json();
      if (s.live && s.live.jobId) {
        var line = document.getElementById('scan-line');
        if (line) line.textContent = s.live.line;
        var sb = document.getElementById('stop-pile');
        if (sb) sb.dataset.job = s.live.jobId;
      }
      if (stamp !== null && s.stamp !== stamp) {
        if (holdStill()) return;
        location.reload();
      }
      stamp = s.stamp;
    } catch (e) {}
  }, 2000);

  document.getElementById('quit').addEventListener('click', async function () {
    this.disabled = true;
    this.textContent = 'Stopping…';
    try {
      await fetch('/quit', { method: 'POST', headers: { 'X-Sally-Local': '1' } });
      document.querySelector('.sub').innerHTML = '<span class="warn">Stopped.</span> You can close this tab.';
    } catch (e) {
      // The socket closing before the reply lands is the expected outcome.
      document.querySelector('.sub').innerHTML = '<span class="warn">Stopped.</span> You can close this tab.';
    }
  });
</script>
</body>
</html>
`))
