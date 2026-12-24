package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// server holds everything the handlers need. There is one per process.
type server struct {
	cfg     *Config
	version string
	port    int
	cache   *printerCache
	limiter *rateLimiter
	logger  *log.Logger
	started time.Time

	// Shown on the status page so a support call can ask for one file path.
	configPath string
	logPath    string

	// stop ends the process cleanly; wired by main so the status page's Quit
	// button doesn't have to kill anything abruptly.
	stop func()

	// The OS calls, injected so the handlers — where the security controls
	// live — can be tested without a real printer attached.
	listPrinters func() ([]Printer, error)
	printPDF     func(cfg *Config, job printJob) error
	canPrintFn   func(cfg *Config) bool
	// labelMediaFn says whether labels print at their actual size, unturned
	// when asked, on this machine (printjob.go).
	labelMediaFn func(cfg *Config) bool
	// now is the clock a print job's budget is measured on (spoolBudget).
	now func() time.Time
	// holdOpen keeps an accepted print job's connection open while it spools
	// (keepOpen); a field so the tests can see when it is used.
	holdOpen func(w http.ResponseWriter, d time.Duration)

	// desk is the scanning agent; nil when scanning could not start.
	desk scanDesk
	// deskErr says why scanning is not available, for the status page.
	deskErr string
	// csrf is a per-process random token the status page embeds and its
	// scanner controls must send back.
	csrf string
}

func newServer(cfg *Config, version string, logger *log.Logger) *server {
	csrf, err := randomHex(32)
	if err != nil {
		// No randomness means no safe controls: requireLocalControl refuses
		// everything while the token is empty.
		logger.Printf("could not make the page token: %v", err)
		csrf = ""
	}
	s := &server{
		csrf:    csrf,
		cfg:     cfg,
		version: version,
		cache:   newPrinterCache(30 * time.Second),
		// Thirty jobs a minute is far above real counter use and far below
		// what a runaway retry loop would cost in paper.
		limiter: newRateLimiter(30, time.Minute),
		logger:  logger,
		started: time.Now(),

		listPrinters: listPrintersOS,
		printPDF:     printPDFOS,
		canPrintFn:   canPrintOS,
		labelMediaFn: labelMediaOS,
		now:          time.Now,
	}
	s.holdOpen = s.keepOpen
	return s
}

func (s *server) logf(format string, args ...any) {
	s.logger.Printf(format, args...)
}

func (s *server) selfOrigin() string {
	return fmt.Sprintf("http://127.0.0.1:%d", s.port)
}

func (s *server) routes() *http.ServeMux {
	mux := http.NewServeMux()

	// The status page and its Quit button: local only, never a web page.
	mux.HandleFunc("/", s.handleStatusPage)
	mux.HandleFunc("/quit", s.requireLocalPage(s.handleQuit))
	mux.HandleFunc("/autostart", s.requireLocalPage(s.handleAutostart))

	// Scanning: the status page's own controls and the JSON it polls. Never
	// a web page; see requireLocalControl.
	s.scanRoutes(mux)

	// The API Sally talks to. Every one of these is behind the origin
	// allowlist; the last two additionally require the token.
	mux.HandleFunc("/v1/ping", s.corsMiddleware(s.handlePing))
	mux.HandleFunc("/v1/printers", s.corsMiddleware(s.requireToken(s.handlePrinters)))
	mux.HandleFunc("/v1/print", s.corsMiddleware(s.requireToken(s.handlePrint)))

	return mux
}

// handlePing is the detection endpoint. It is deliberately cheap: Sally probes
// it on page load with a short timeout, and a slow answer would delay a print.
//
// It also delivers the token, which is what makes pairing invisible to the
// user: only an allowlisted origin gets a response it can read, so only Sally
// ever learns the token, and it learns it without anyone copying anything.
func (s *server) handlePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	body := map[string]any{
		"name":      "sally-print-agent",
		"version":   s.version,
		"machineId": s.cfg.MachineID,
		"port":      s.port,
		"uptimeSec": int(time.Since(s.started).Seconds()),
		// Sally hides its printer picker when this is false: the agent can list
		// printers on a machine that cannot spool to them, and offering a choice
		// that is then ignored is worse than offering none.
		"canPrint": s.canPrint(),
		// What this agent does beyond printing a PDF as it is. Always a list,
		// so Sally can tell "none" from an agent that predates the field.
		"features": s.features(),
	}
	// No Origin means a non-browser caller (curl, another local process). It
	// gets to see that the agent is alive, but never the token.
	if originAllowed(r.Header.Get("Origin"), s.cfg.AllowedOrigins) {
		body["token"] = s.cfg.Token
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *server) handlePrinters(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	list, err := s.printers()
	if err != nil {
		s.logf("printer enumeration failed: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "could not list printers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"printers": list})
}

func (s *server) canPrint() bool { return s.canPrintFn(s.cfg) }

// labelMedia reports whether label jobs print here as Sally asks: at their
// actual size, and unturned for rotate=straight. Only a machine that can print
// at all can.
func (s *server) labelMedia() bool { return s.canPrint() && s.labelMediaFn(s.cfg) }

// features is the ping's list. label-media appears only where labelMedia holds,
// so a machine that would shrink or turn labels keeps them in the browser.
func (s *server) features() []string {
	features := []string{}
	if s.labelMedia() {
		features = append(features, labelMediaFeature)
	}
	return features
}

func (s *server) printers() ([]Printer, error) {
	return s.cache.get(time.Now(), s.listPrinters)
}

// handlePrint spools one PDF.
//
// Query: printer (optional — empty means the default), copies, job; for labels
// also fit, rotate and pages (printjob.go), and then printer is required.
// Body:  the PDF itself, Content-Type: application/pdf.
//
// The Content-Type requirement is not pedantry: it is not a CORS-safelisted
// value, so the browser must preflight, and the preflight is where a hostile
// origin is turned away. A "simple" POST would already have printed.
//
// The answer is ok only once the spooler has taken the job. Any failure is
// reported as one and nothing is tried a second time: a job that reached the
// queue would print twice.
func (s *server) handlePrint(w http.ResponseWriter, r *http.Request) {
	// Sally's wait started before the upload; a job's budget counts from here.
	arrived := s.now()
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/pdf" {
		writeJSONError(w, http.StatusUnsupportedMediaType, "send the PDF with Content-Type: application/pdf")
		return
	}

	q := r.URL.Query()
	// Label parameters are checked before anything is read or counted: a job
	// this agent would print other than as asked must not print at all.
	opts, err := parsePrintOptions(q)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if opts.isLabel() {
		if strings.TrimSpace(q.Get("printer")) == "" {
			writeJSONError(w, http.StatusBadRequest,
				"name the printer for labels: they never go to the default printer")
			return
		}
		if !s.labelMedia() {
			writeJSONCode(w, http.StatusServiceUnavailable, "no_label_media", errNoLabelMedia.Error())
			return
		}
	}

	if !s.limiter.allow(time.Now()) {
		writeJSONError(w, http.StatusTooManyRequests, "too many print jobs — slow down")
		return
	}

	// Straight to a temp file: the spooler wants a path, and a long run of
	// labels has no business sitting in memory on the way there.
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	path, err := spoolUpload(r.Body)
	if err != nil {
		switch {
		case errors.Is(err, errNotPDF):
			writeJSONError(w, http.StatusBadRequest, "that is not a PDF")
		case errors.Is(err, errUploadRead):
			writeJSONError(w, http.StatusRequestEntityTooLarge, "the PDF is too large to print")
		default:
			s.logf("spooling to a temp file failed: %v", err)
			writeJSONError(w, http.StatusInternalServerError, "could not prepare the document")
		}
		return
	}
	defer os.Remove(path)

	copies := clampCopies(atoiOr(q.Get("copies"), 1))
	jobName := sanitiseJobName(q.Get("job"))

	list, err := s.printers()
	if err != nil {
		s.logf("printer enumeration failed: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "could not list printers")
		return
	}
	// Only a name the OS itself gave us ever reaches a command line.
	printer, err := resolvePrinter(q.Get("printer"), list)
	if err != nil {
		s.cache.invalidate() // the queue may have been removed since we cached
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	job := printJob{
		path:    path,
		printer: printer,
		jobName: jobName,
		copies:  copies,
		opts:    opts,
		timeout: spoolBudget(opts, arrived, s.now()),
	}
	if job.timeout < minSpoolWindow {
		// Sally stops waiting before the spooler could finish: printing now
		// would print a run Sally reports as unconfirmed. Nothing is printed.
		s.logf("not printing %q to %q: Sally's wait ran out before the printer was reached", jobName, printer)
		writeJSONError(w, http.StatusGatewayTimeout,
			"Sally Desktop ran out of time before reaching the printer; nothing was printed")
		return
	}
	// Accepted: the token, the parameters, the rate limit, the whole upload,
	// the PDF check and the printer have all passed. The server's 90 s write
	// timeout counts from the request's headers, and the printer list and the
	// spooler can outlast it; a reply lost that way could have the browser
	// send the job again, so the reply is kept open as long as the spooler
	// may take.
	s.holdOpen(w, job.timeout+replyGrace)

	if err := s.printPDF(s.cfg, job); err != nil {
		if isNoHelper(err) {
			// Distinct status and code so Sally can fall back to the browser's
			// print dialog instead of telling the user printing failed.
			s.logf("no PDF print helper installed; asking Sally to fall back")
			writeJSONCode(w, http.StatusServiceUnavailable, "no_pdf_helper",
				"this machine has no PDF print helper installed")
			return
		}
		if opts.isLabel() {
			s.logf("printing labels (%s) to %q failed: %v", opts, printer, err)
			switch {
			case errors.Is(err, errPrintTimeout):
				writeJSONError(w, http.StatusGatewayTimeout, fmt.Sprintf(
					"the print queue did not take the labels within %d seconds", int(job.timeout.Seconds())))
			case errors.Is(err, errNoLabelMedia):
				writeJSONCode(w, http.StatusServiceUnavailable, "no_label_media", errNoLabelMedia.Error())
			default:
				writeJSONError(w, http.StatusInternalServerError, "the printer rejected the job")
			}
			return
		}
		s.logf("printing to %q failed: %v", printer, err)
		writeJSONError(w, http.StatusInternalServerError, "the printer rejected the job")
		return
	}

	if opts.isLabel() {
		s.logf("printed %q to %q (%d cop%s; labels: %s)", jobName, printer, copies, plural(copies), opts)
	} else {
		s.logf("printed %q to %q (%d cop%s)", jobName, printer, copies, plural(copies))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"printer": printer,
		"copies":  copies,
	})
}

// keepOpen keeps this request's connection open for d from now, past the
// server's read and write timeouts, which count from the request's headers.
// It is used only once a print job is accepted, so it can never keep a slow
// upload or a refused request open. The test recorder cannot hold anything
// open, which is not worth a log line.
func (s *server) keepOpen(w http.ResponseWriter, d time.Duration) {
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(d)
	if err := rc.SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		s.logf("could not keep the reply open: %v", err)
	}
	if err := rc.SetReadDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		s.logf("could not keep the request open: %v", err)
	}
}

// handleAutostart turns "start at login" on or off from the status page.
//
// Behind requireLocalPage for the same reason /quit is: a web page must not
// be able to register a background process on the viewer's machine, and an
// allowlisted origin is still a web page. Only the agent's own status page
// reaches this.
func (s *server) handleAutostart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	enable := r.URL.Query().Get("enable") == "true"

	var err error
	if enable {
		err = enableAutostart()
	} else {
		err = disableAutostart()
	}
	if err != nil {
		s.logf("autostart change failed: %v", err)
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	state, _ := autostartState()
	s.logf("start at login set to %v", state.Enabled)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": state.Enabled})
}

func (s *server) handleQuit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	s.logf("quit requested from the status page")
	// Let the response flush before the process goes away.
	go func() {
		time.Sleep(150 * time.Millisecond)
		s.stop()
	}()
}

// ── small helpers ──────────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	// The agent's replies are never a page and never cacheable.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSONCode(w, status, "", message)
}

func writeJSONCode(w http.ResponseWriter, status int, code, message string) {
	body := map[string]any{"error": message}
	if code != "" {
		body["code"] = code
	}
	writeJSON(w, status, body)
}

func atoiOr(s string, fallback int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return fallback
	}
	return n
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}
