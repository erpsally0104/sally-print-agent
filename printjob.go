package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

/*
Print jobs, and labels in particular
────────────────────────────────────

Every document the agent spools is a printJob. Invoices, vouchers and reports
arrive with a printer, copies and a title, and are spooled exactly as they
always were. Barcode labels (erp-sally docs/barcodes.md, D15) add three query
parameters, which Sally sends only to an agent whose ping lists label-media:

  fit=actual       print at the PDF's own size: never shrink or grow it to
                   fit the paper
  rotate=auto      leave the turning to the printer and driver, as for any job
  rotate=straight  turn automatic rotation off: the page goes to the printer
                   the way it is in the PDF
  pages=N          pages in the PDF; Sally waits 60 s plus 1 s a page, at most
                   10 minutes, and the agent's own wait follows (spoolBudget)

Sally chooses auto or straight for each printer with its two-label test
(Settings → Barcodes & Labels): label A goes with rotate=auto, label B with
rotate=straight, and the person says which came out straight.

A label job is printed only the way it was asked for, or not at all: it names
its printer (never the default), it never takes a fallback route that cannot
honour fit or rotate, and nothing here runs a spooler command twice, because a
job that reached the queue would then print twice.

The command lines are built here rather than in the per-OS files so that their
tests run on every OS: CI runs on Linux, and Windows cannot be run here.
*/

// labelMediaFeature is listed in the ping's features when this build, on this
// machine, prints labels at their actual size and leaves them unturned when
// asked. Sally sends label jobs, roll labels and A4 sheets alike, only to an
// agent that lists it; an older agent's labels go through the browser.
const labelMediaFeature = "label-media"

const (
	fitActual      = "actual"
	rotateAuto     = "auto"
	rotateStraight = "straight"

	// maxLabelPages is Sally's largest label PDF: 1,000 labels, at most one a
	// page. Sally sends Sally Desktop parts of 200 roll labels or 4 sheets.
	maxLabelPages = 1000
)

// printOptions are the label parameters of /v1/print. The zero value is an
// ordinary job, spooled exactly as before these parameters existed.
type printOptions struct {
	// Fit is "" (the platform's usual handling) or "actual".
	Fit string
	// Rotate is "" (as for any job), "auto" (the same, said out loud) or
	// "straight".
	Rotate string
	// Pages is the page count Sally gives for the PDF, or 0 when not given.
	Pages int
}

// isLabel reports a label job. Any one of the three parameters marks one.
func (o printOptions) isLabel() bool { return o.Fit != "" || o.Rotate != "" || o.Pages > 0 }

// String describes the options for the log.
func (o printOptions) String() string {
	var parts []string
	if o.Fit != "" {
		parts = append(parts, "fit="+o.Fit)
	}
	if o.Rotate != "" {
		parts = append(parts, "rotate="+o.Rotate)
	}
	if o.Pages > 0 {
		parts = append(parts, "pages="+strconv.Itoa(o.Pages))
	}
	return strings.Join(parts, " ")
}

// parsePrintOptions reads fit, rotate and pages strictly. A value the agent
// does not know is refused rather than guessed at: a guess here is a run of
// labels shrunk or turned on the roll.
func parsePrintOptions(q url.Values) (printOptions, error) {
	var o printOptions

	fit, given, err := oneValue(q, "fit")
	if err != nil {
		return printOptions{}, err
	}
	if given {
		if fit != fitActual {
			return printOptions{}, fmt.Errorf("fit must be %q, not %q", fitActual, shorten(fit))
		}
		o.Fit = fit
	}

	rotate, given, err := oneValue(q, "rotate")
	if err != nil {
		return printOptions{}, err
	}
	if given {
		if rotate != rotateAuto && rotate != rotateStraight {
			return printOptions{}, fmt.Errorf("rotate must be %q or %q, not %q", rotateAuto, rotateStraight, shorten(rotate))
		}
		o.Rotate = rotate
	}

	pages, given, err := oneValue(q, "pages")
	if err != nil {
		return printOptions{}, err
	}
	if given {
		n, ok := wholeNumber(pages)
		if !ok || n < 1 || n > maxLabelPages {
			return printOptions{}, fmt.Errorf("pages must be a whole number from 1 to %d, not %q", maxLabelPages, shorten(pages))
		}
		o.Pages = n
	}
	return o, nil
}

// oneValue returns a query parameter that may be given at most once.
func oneValue(q url.Values, name string) (value string, given bool, err error) {
	vs, ok := q[name]
	if !ok {
		return "", false, nil
	}
	if len(vs) != 1 {
		return "", true, fmt.Errorf("%s is given %d times; give it once", name, len(vs))
	}
	return vs[0], true, nil
}

// wholeNumber accepts plain decimal digits only: no sign, space or exponent.
func wholeNumber(s string) (int, bool) {
	if s == "" || len(s) > 6 {
		return 0, false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// shorten keeps a refused value short enough to quote back in an error.
func shorten(s string) string {
	const max = 40
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

// printJob is one document on its way to the spooler.
type printJob struct {
	path    string // the temp file holding the PDF
	printer string // always a name the OS reported (resolvePrinter)
	jobName string
	copies  int
	opts    printOptions
	// timeout bounds the spooler command (spoolBudget).
	timeout time.Duration
}

// lpArgs builds the arguments for CUPS's lp, on macOS and Linux. With no label
// options they are exactly what the agent has always sent: -d, -n, -t when the
// job has a title, then the file.
//
// Labels add CUPS job options ("Command-Line Printing and Options" in the CUPS
// documentation, /usr/share/doc/cups/help/options.html on a Mac; lp(1)):
//
//	fit=actual       -o fit-to-page=false -o fitplot=false -o print-scaling=none
//	rotate=straight  -o orientation-requested=3 -o landscape=false
//	rotate=auto      nothing: the queue's own handling, as for any job
//
// fit-to-page is CUPS's scale-to-fit switch, and without it "the default is to
// use the size specified in the file". macOS's PDF filters (cgpdftopdf and
// cgpdftoraster) also read the older name fitplot, which wins over
// fit-to-page, so both are turned off and a default saved with lpoptions
// cannot shrink the labels. With both off those filters never scale a page,
// but a rotation saved as the queue's default (landscape, or
// orientation-requested=4) still turns it, so rotate=auto follows that
// default and rotate=straight overrides it (below). print-scaling=none is
// the IPP attribute (PWG 5100.13) that a driverless queue hands to a printer
// which takes the PDF itself; CUPS's own filters ignore it.
// orientation-requested=3 is "portrait orientation (no rotation)"; a saved
// landscape default wins over it in macOS's filters, so landscape=false turns
// that off. Never media, page size or landscape: the page size is the PDF's.
func lpArgs(job printJob) []string {
	args := []string{"-d", job.printer, "-n", strconv.Itoa(job.copies)}
	if job.jobName != "" {
		args = append(args, "-t", job.jobName)
	}
	if job.opts.Fit == fitActual {
		args = append(args, "-o", "fit-to-page=false", "-o", "fitplot=false", "-o", "print-scaling=none")
	}
	if job.opts.Rotate == rotateStraight {
		args = append(args, "-o", "orientation-requested=3", "-o", "landscape=false")
	}
	return append(args, job.path)
}

// sumatraArgs builds the arguments for the Windows PDF helper, SumatraPDF.
// With no label options they are exactly what the agent has always sent:
// -print-to, -silent, -exit-when-done, a copy count only above one, the file.
//
// Labels add print settings (SumatraPDF's "Command line arguments" page,
// -print-settings, checked against Print.cpp of 3.5.2, the version
// fetch-helper.sh pins):
//
//	fit=actual       noscale: actual size, placed at the top left of the
//	                 paper rather than shrunk to fit (the default)
//	rotate=straight  disable-auto-rotation (3.5 and later): a page wider
//	                 than tall is no longer turned to stand upright. 3.5.2
//	                 still turns it once when it takes the printer to be in
//	                 landscape (the driver says so, or says nothing and its
//	                 paper is wider than tall); there auto comes out
//	                 straight, and the two-label test finds that out
//	rotate=auto      nothing: SumatraPDF turns the page, as for any job
//
// Never portrait, landscape or paper=: in 3.5.2 portrait and landscape skip
// the step that sizes the paper to the PDF's first page, and Sally sends none
// of them.
func sumatraArgs(job printJob) []string {
	args := []string{"-print-to", job.printer, "-silent", "-exit-when-done"}
	var settings []string
	if job.opts.Fit == fitActual {
		settings = append(settings, "noscale")
	}
	if job.opts.Rotate == rotateStraight {
		settings = append(settings, "disable-auto-rotation")
	}
	if job.copies > 1 {
		// SumatraPDF spells a copy count as "<n>x" in its print settings.
		settings = append(settings, strconv.Itoa(job.copies)+"x")
	}
	if len(settings) > 0 {
		args = append(args, "-print-settings", strings.Join(settings, ","))
	}
	return append(args, job.path)
}

// How long Sally waits for the agent to confirm a job: agentPrintTimeoutMs in
// erp-sally's apps/web/src/lib/print-agent.ts, 60 s plus 1 s a page, at most
// 10 minutes ("the agent's own cap"). Sally's clock starts before the upload.
const (
	sallyWaitBase    = 60 * time.Second
	sallyWaitPerPage = time.Second
	sallyWaitCap     = 10 * time.Minute

	// spoolHeadroom is kept back from Sally's wait for the reply, so that the
	// agent's own answer, a timeout included, reaches Sally before Sally stops
	// waiting.
	spoolHeadroom = 5 * time.Second

	// minSpoolWindow is the least time worth handing the spooler. A job with a
	// page count that has less left of Sally's wait is not started at all, so
	// that nothing prints that Sally has stopped waiting for.
	minSpoolWindow = time.Second

	// replyGrace keeps a job's connection open this long past its spooler
	// timeout, for the reply.
	replyGrace = 10 * time.Second
)

// sallyWait is Sally's wait for a job of pages pages.
func sallyWait(pages int) time.Duration {
	if pages < 0 {
		pages = 0
	}
	d := sallyWaitBase + time.Duration(pages)*sallyWaitPerPage
	if d > sallyWaitCap {
		d = sallyWaitCap
	}
	return d
}

// spoolBudget is how long the spooler may take for a job that arrived at
// arrived, when it starts at now. A job with a page count must be done
// spoolHeadroom before Sally stops waiting, and Sally's wait counts from the
// upload, so the upload and the printer list come out of the same budget; the
// result can be zero or less. A job with no page count keeps the 60 s from now
// that every job has always had.
func spoolBudget(o printOptions, arrived, now time.Time) time.Duration {
	if o.Pages <= 0 {
		return commandTimeout
	}
	return arrived.Add(sallyWait(o.Pages) - spoolHeadroom).Sub(now)
}

// errPrintTimeout means the spooler command did not finish in its time. The
// job may or may not have reached the queue, so it is reported, never retried.
var errPrintTimeout = errors.New("the spooler did not finish in time")

// errNoLabelMedia means this build, on this machine, cannot print labels at
// their actual size and unturned, so it does not list label-media and refuses
// a label job rather than print it some other way.
var errNoLabelMedia = errors.New("labels cannot print through Sally Desktop on this computer")

// spoolerWaitDelay bounds how long the agent waits for a spooler command's
// output after the command has exited or been stopped. A variable only so the
// tests need not wait the full five seconds.
var spoolerWaitDelay = 5 * time.Second

// runSpooler runs one spooler command, lp or the PDF helper, for at most
// timeout, and returns its output for the log. It runs the command once.
func runSpooler(timeout time.Duration, prepare func(*exec.Cmd) *exec.Cmd, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := prepare(exec.CommandContext(ctx, name, args...))
	cmd.WaitDelay = spoolerWaitDelay
	out, err := cmd.CombinedOutput()
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		// The spooler exited saying yes, and something it started still holds
		// its output. The job is queued; calling that a failure would send an
		// invoice to the browser to be printed a second time.
		return out, nil
	}
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return out, fmt.Errorf("%w (%s): %v", errPrintTimeout, timeout, err)
	}
	return out, err
}

// spoolerRun is how each OS's printPDFOS runs its spooler command. It is a
// variable so the tests can see, without printing, the command, arguments and
// timeout each OS asks for.
var spoolerRun = func(timeout time.Duration, name string, args ...string) ([]byte, error) {
	return runSpooler(timeout, hidden, name, args...)
}

// windowsPrint is printPDFOS on Windows, given the helper findHelper found and
// where the installer puts its own. It lives here, outside the Windows-only
// file, so that its wiring is tested on every OS.
func windowsPrint(job printJob, helper string, bundled []string,
	viaVerb func(path, printer string) error,
	verbUnavailable func(error) bool,
) error {
	return windowsRoute(job, helper, isBundledHelper(helper, bundled), printViaHelper, viaVerb, verbUnavailable)
}

// printViaHelper runs SumatraPDF once. It returns when the pages are in the
// spooler, and its exit code says whether that failed.
func printViaHelper(helper string, job printJob) error {
	if out, err := spoolerRun(job.timeout, helper, sumatraArgs(job)...); err != nil {
		return fmt.Errorf("print helper failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// windowsRoute picks how a job reaches a Windows printer, and sends it once.
//
// Ordinary jobs keep the order they always had: the PDF helper, else the
// shell's printto verb, else errNoPdfHelper so that Sally falls back to the
// browser. A label job goes only through the helper Sally Desktop ships
// (bundled), the one fetch-helper.sh pins: the printto verb can neither print
// at actual size nor keep a page unturned, and a helper older than 3.5
// ignores disable-auto-rotation without saying so.
func windowsRoute(job printJob, helper string, bundled bool,
	viaHelper func(helper string, job printJob) error,
	viaVerb func(path, printer string) error,
	verbUnavailable func(error) bool,
) error {
	if job.opts.isLabel() {
		if helper == "" {
			return errNoPdfHelper
		}
		if !bundled {
			return errNoLabelMedia
		}
		return viaHelper(helper, job)
	}
	if helper != "" {
		return viaHelper(helper, job)
	}
	if err := viaVerb(job.path, job.printer); err == nil {
		return nil
	} else if !verbUnavailable(err) {
		return err
	}
	return errNoPdfHelper
}

// isBundledHelper reports whether helper is one of the copies the installer
// puts beside the agent. Paths compare as Windows compares them: cleaned, and
// without regard to case.
func isBundledHelper(helper string, bundled []string) bool {
	if helper == "" {
		return false
	}
	h := filepath.Clean(helper)
	for _, b := range bundled {
		if b != "" && strings.EqualFold(h, filepath.Clean(b)) {
			return true
		}
	}
	return false
}

// errUploadRead marks a failure reading the request body, which the handler
// answers as it always has (too large), apart from a failure writing the
// temp file.
var errUploadRead = errors.New("reading the upload")

// errNotPDF means the body does not start like a PDF. It is found from the
// first bytes, so the rest of such a body is never read or written to disk.
var errNotPDF = errors.New("that is not a PDF")

// spoolUpload streams a request body into a private temp file, because both
// platforms' print paths take a path rather than a stream. The document is
// never held in memory: a 200-label run is written to disk once and read back
// only by the spooler. A body that does not start like a PDF is refused with
// errNotPDF as soon as its first bytes show it. The file exists only when err
// is nil, and the caller removes it.
func spoolUpload(body io.Reader) (path string, err error) {
	f, err := os.CreateTemp("", "sally-print-*.pdf")
	if err != nil {
		return "", fmt.Errorf("creating a temporary file: %w", err)
	}
	path = f.Name()
	fail := func(err error) (string, error) {
		f.Close()
		os.Remove(path)
		return "", err
	}
	// 0600: the spooled document is the user's business and nobody else's.
	if err := f.Chmod(0o600); err != nil && !isWindows() {
		return fail(fmt.Errorf("securing %s: %w", path, err))
	}
	src := &uploadReader{r: body}
	if _, err := io.Copy(f, src); err != nil {
		switch {
		case src.notPDF:
			return fail(errNotPDF)
		case src.err != nil:
			return fail(fmt.Errorf("%w: %v", errUploadRead, src.err))
		}
		return fail(fmt.Errorf("writing %s: %w", path, err))
	}
	// A body too short to tell is not a PDF either.
	if !looksLikePDF(src.head) {
		return fail(errNotPDF)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", fmt.Errorf("closing %s: %w", path, err)
	}
	return path, nil
}

// uploadReader keeps the first bytes of the body and stops at once when they
// are not a PDF's, and keeps the error reading it, so a read failure is told
// apart from a write failure.
type uploadReader struct {
	r      io.Reader
	head   []byte
	notPDF bool
	err    error
}

// uploadHeadBytes is enough for looksLikePDF, which wants more than four.
const uploadHeadBytes = 5

func (u *uploadReader) Read(p []byte) (int, error) {
	n, err := u.r.Read(p)
	if room := uploadHeadBytes - len(u.head); room > 0 && n > 0 {
		u.head = append(u.head, p[:min(n, room)]...)
		if len(u.head) == uploadHeadBytes && !looksLikePDF(u.head) {
			u.notPDF = true
			return 0, errNotPDF
		}
	}
	if err != nil && err != io.EOF {
		u.err = err
	}
	return n, err
}
