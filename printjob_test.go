package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

/*
The label parameters and the command lines they become. These run on every
OS, Windows's SumatraPDF arguments included, because CI runs on Linux and the
Windows path cannot be run here at all.
*/

func TestParsePrintOptions(t *testing.T) {
	ok := []struct {
		query string
		want  printOptions
	}{
		{"", printOptions{}},
		{"printer=Office+Laser&copies=2&job=INV-1", printOptions{}},
		{"fit=actual", printOptions{Fit: "actual"}},
		{"rotate=auto", printOptions{Rotate: "auto"}},
		{"rotate=straight", printOptions{Rotate: "straight"}},
		{"pages=1", printOptions{Pages: 1}},
		{"pages=200", printOptions{Pages: 200}},
		{"pages=1000", printOptions{Pages: 1000}},
		{"pages=007", printOptions{Pages: 7}},
		{"fit=actual&rotate=straight&pages=200", printOptions{Fit: "actual", Rotate: "straight", Pages: 200}},
	}
	for _, c := range ok {
		t.Run("accepts "+c.query, func(t *testing.T) {
			q, _ := url.ParseQuery(c.query)
			got, err := parsePrintOptions(q)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if got != c.want {
				t.Fatalf("got %+v, want %+v", got, c.want)
			}
		})
	}

	refused := []struct {
		query, says string
	}{
		{"fit=fill", `fit must be "actual"`},
		{"fit=Actual", `fit must be "actual"`},
		{"fit=", `fit must be "actual"`},
		{"fit=actual&fit=actual", "fit is given 2 times"},
		{"rotate=sideways", `rotate must be "auto" or "straight"`},
		{"rotate=STRAIGHT", `rotate must be "auto" or "straight"`},
		{"rotate=", `rotate must be "auto" or "straight"`},
		{"rotate=auto&rotate=straight", "rotate is given 2 times"},
		{"pages=0", "pages must be a whole number from 1 to 1000"},
		{"pages=1001", "pages must be a whole number from 1 to 1000"},
		{"pages=-1", "pages must be a whole number"},
		{"pages=%2B5", "pages must be a whole number"},
		{"pages=1e3", "pages must be a whole number"},
		{"pages=+5", "pages must be a whole number"}, // + is a space in a query
		{"pages=2.5", "pages must be a whole number"},
		{"pages=", "pages must be a whole number"},
		{"pages=99999999999999999999", "pages must be a whole number"},
		{"pages=1&pages=2", "pages is given 2 times"},
	}
	for _, c := range refused {
		t.Run("refuses "+c.query, func(t *testing.T) {
			q, _ := url.ParseQuery(c.query)
			got, err := parsePrintOptions(q)
			if err == nil {
				t.Fatalf("accepted as %+v", got)
			}
			if !strings.Contains(err.Error(), c.says) {
				t.Fatalf("error %q does not say %q", err, c.says)
			}
			if got != (printOptions{}) {
				t.Fatalf("a refusal must not hand back options: %+v", got)
			}
		})
	}

	t.Run("a long refused value is shortened in the error", func(t *testing.T) {
		q := url.Values{"rotate": {strings.Repeat("x", 500)}}
		_, err := parsePrintOptions(q)
		if err == nil || len(err.Error()) > 120 {
			t.Fatalf("error %q", err)
		}
	})
}

func TestIsLabel(t *testing.T) {
	if (printOptions{}).isLabel() {
		t.Fatal("an invoice is not a label job")
	}
	for _, o := range []printOptions{{Fit: "actual"}, {Rotate: "auto"}, {Rotate: "straight"}, {Pages: 1}} {
		if !o.isLabel() {
			t.Fatalf("%+v should be a label job", o)
		}
	}
}

// invoiceJob is an ordinary job as the handler builds it.
func invoiceJob(copies int, title string) printJob {
	return printJob{path: "/tmp/sally-print-1.pdf", printer: "Office Laser", jobName: title, copies: copies, timeout: commandTimeout}
}

// TestLpArgsForInvoicesAreUnchanged is the golden test: an ordinary job builds
// exactly the arguments printPDFOS built before labels existed.
func TestLpArgsForInvoicesAreUnchanged(t *testing.T) {
	cases := []struct {
		job  printJob
		want []string
	}{
		{invoiceJob(1, "INV-0001"), []string{"-d", "Office Laser", "-n", "1", "-t", "INV-0001", "/tmp/sally-print-1.pdf"}},
		{invoiceJob(3, "Sally document"), []string{"-d", "Office Laser", "-n", "3", "-t", "Sally document", "/tmp/sally-print-1.pdf"}},
		{invoiceJob(1, ""), []string{"-d", "Office Laser", "-n", "1", "/tmp/sally-print-1.pdf"}},
	}
	for _, c := range cases {
		if got := lpArgs(c.job); !reflect.DeepEqual(got, c.want) {
			t.Errorf("lpArgs(%d copies, %q)\n got %q\nwant %q", c.job.copies, c.job.jobName, got, c.want)
		}
	}
}

// TestSumatraArgsForInvoicesAreUnchanged is the golden test for Windows.
func TestSumatraArgsForInvoicesAreUnchanged(t *testing.T) {
	cases := []struct {
		job  printJob
		want []string
	}{
		{invoiceJob(1, "INV-0001"), []string{"-print-to", "Office Laser", "-silent", "-exit-when-done", "/tmp/sally-print-1.pdf"}},
		{invoiceJob(2, "INV-0001"), []string{"-print-to", "Office Laser", "-silent", "-exit-when-done", "-print-settings", "2x", "/tmp/sally-print-1.pdf"}},
		{invoiceJob(20, ""), []string{"-print-to", "Office Laser", "-silent", "-exit-when-done", "-print-settings", "20x", "/tmp/sally-print-1.pdf"}},
	}
	for _, c := range cases {
		if got := sumatraArgs(c.job); !reflect.DeepEqual(got, c.want) {
			t.Errorf("sumatraArgs(%d copies)\n got %q\nwant %q", c.job.copies, got, c.want)
		}
	}
}

// labelCombos is every fit and rotate a label job can carry, with the exact lp
// options and SumatraPDF settings each must add. pages never changes them.
var labelCombos = []struct {
	fit, rotate string
	lp          []string
	sumatra     string // the -print-settings value; "" for none
}{
	{"", "", nil, ""},
	{"", "auto", nil, ""},
	{"", "straight", []string{"-o", "orientation-requested=3", "-o", "landscape=false"}, "disable-auto-rotation"},
	{"actual", "", []string{"-o", "fit-to-page=false", "-o", "fitplot=false", "-o", "print-scaling=none"}, "noscale"},
	{"actual", "auto", []string{"-o", "fit-to-page=false", "-o", "fitplot=false", "-o", "print-scaling=none"}, "noscale"},
	{"actual", "straight", []string{
		"-o", "fit-to-page=false", "-o", "fitplot=false", "-o", "print-scaling=none",
		"-o", "orientation-requested=3", "-o", "landscape=false",
	}, "noscale,disable-auto-rotation"},
}

func labelJob(fit, rotate string, pages, copies int) printJob {
	o := printOptions{Fit: fit, Rotate: rotate, Pages: pages}
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	return printJob{path: "/tmp/sally-print-2.pdf", printer: "TSC TE244", jobName: "Labels 1-200", copies: copies, opts: o, timeout: spoolBudget(o, t0, t0)}
}

func TestLpArgsForEveryLabelCombination(t *testing.T) {
	for _, c := range labelCombos {
		for _, pages := range []int{0, 1, 4, 200} {
			job := labelJob(c.fit, c.rotate, pages, 1)
			want := append([]string{"-d", "TSC TE244", "-n", "1", "-t", "Labels 1-200"}, c.lp...)
			want = append(want, "/tmp/sally-print-2.pdf")
			if got := lpArgs(job); !reflect.DeepEqual(got, want) {
				t.Errorf("fit=%q rotate=%q pages=%d\n got %q\nwant %q", c.fit, c.rotate, pages, got, want)
			}
		}
	}
}

func TestSumatraArgsForEveryLabelCombination(t *testing.T) {
	for _, c := range labelCombos {
		for _, pages := range []int{0, 1, 4, 200} {
			for _, copies := range []int{1, 2} {
				job := labelJob(c.fit, c.rotate, pages, copies)
				settings := c.sumatra
				if copies > 1 {
					settings = strings.TrimPrefix(settings+",2x", ",")
				}
				want := []string{"-print-to", "TSC TE244", "-silent", "-exit-when-done"}
				if settings != "" {
					want = append(want, "-print-settings", settings)
				}
				want = append(want, "/tmp/sally-print-2.pdf")
				if got := sumatraArgs(job); !reflect.DeepEqual(got, want) {
					t.Errorf("fit=%q rotate=%q pages=%d copies=%d\n got %q\nwant %q", c.fit, c.rotate, pages, copies, got, want)
				}
			}
		}
	}
}

// TestLabelArgsNeverSetPaperOrOrientation pins Sally's rule: the page size is
// the PDF's and the media the printer's, so the agent never names a paper size
// or asks for landscape or portrait.
func TestLabelArgsNeverSetPaperOrOrientation(t *testing.T) {
	for _, c := range labelCombos {
		job := labelJob(c.fit, c.rotate, 200, 2)
		for _, a := range lpArgs(job) {
			for _, bad := range []string{"media=", "PageSize=", "landscape=true", "orientation-requested=4", "orientation-requested=5", "fit-to-page=true"} {
				if strings.Contains(a, bad) {
					t.Errorf("lp argument %q for fit=%q rotate=%q", a, c.fit, c.rotate)
				}
			}
			if a == "landscape" {
				t.Errorf("lp asks for landscape for fit=%q rotate=%q", c.fit, c.rotate)
			}
		}
		for _, a := range sumatraArgs(job) {
			for _, bad := range []string{"paper=", "paperkind=", "portrait", "landscape", "fit", "shrink", "rotate="} {
				if strings.Contains(a, bad) {
					t.Errorf("SumatraPDF argument %q for fit=%q rotate=%q", a, c.fit, c.rotate)
				}
			}
		}
	}
}

// TestSpoolBudgetFollowsSallysWait: Sally waits 60 s plus 1 s a page, at most
// 10 minutes (agentPrintTimeoutMs), from before the upload. The agent counts
// that wait from the request's arrival and gives the spooler what is left less
// 5 s, so its own answer, a timeout included, arrives while Sally still
// listens; a job with no page count keeps the 60 s every job has always had.
func TestSpoolBudgetFollowsSallysWait(t *testing.T) {
	waits := []struct {
		pages int
		want  time.Duration
	}{
		{0, 60 * time.Second}, {1, 61 * time.Second}, {200, 260 * time.Second},
		{540, 600 * time.Second}, {541, 600 * time.Second}, {1000, 600 * time.Second},
	}
	for _, c := range waits {
		if got := sallyWait(c.pages); got != c.want {
			t.Errorf("sallyWait(%d) = %s, want %s", c.pages, got, c.want)
		}
	}

	arrived := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	budgets := []struct {
		opts    printOptions
		elapsed time.Duration // upload and printer list, before the spooler starts
		want    time.Duration
	}{
		{printOptions{}, 0, 60 * time.Second},
		{printOptions{}, 50 * time.Second, 60 * time.Second}, // invoices keep their 60 s
		{printOptions{Fit: "actual", Rotate: "straight"}, 0, 60 * time.Second},
		{printOptions{Pages: 1}, 0, 56 * time.Second},
		{printOptions{Fit: "actual", Pages: 4}, 0, 59 * time.Second},
		{printOptions{Fit: "actual", Rotate: "auto", Pages: 200}, 0, 255 * time.Second},
		{printOptions{Fit: "actual", Rotate: "auto", Pages: 200}, 60 * time.Second, 195 * time.Second},
		{printOptions{Pages: 1000}, 0, 595 * time.Second},
		{printOptions{Pages: 1000}, 595 * time.Second, 0},
		{printOptions{Pages: 1}, 60 * time.Second, -4 * time.Second},
	}
	for _, c := range budgets {
		if got := spoolBudget(c.opts, arrived, arrived.Add(c.elapsed)); got != c.want {
			t.Errorf("spoolBudget(%+v, %s in) = %s, want %s", c.opts, c.elapsed, got, c.want)
		}
	}
	if commandTimeout != 60*time.Second {
		t.Fatalf("an ordinary job's timeout changed to %s", commandTimeout)
	}

	for pages := 1; pages <= maxLabelPages; pages++ {
		for _, elapsed := range []time.Duration{0, time.Second, 30 * time.Second} {
			start := arrived.Add(elapsed)
			if end := start.Add(spoolBudget(printOptions{Pages: pages}, arrived, start)); !end.Before(arrived.Add(sallyWait(pages))) {
				t.Fatalf("pages=%d, %s in: the spooler could run until %s, past Sally's wait", pages, elapsed, end.Sub(arrived))
			}
		}
	}
}

// TestSpoolerHelperProcess is not a test: runSpooler's tests start the test
// binary again as a stand-in for lp or SumatraPDF.
func TestSpoolerHelperProcess(t *testing.T) {
	switch os.Getenv("SALLY_SPOOLER_HELPER") {
	case "":
		return
	case "ok":
		fmt.Print("request id is TSC-42 (1 file(s))")
		os.Exit(0)
	case "fail":
		fmt.Fprint(os.Stderr, "lp: The printer or class does not exist.")
		os.Exit(1)
	case "hang":
		time.Sleep(time.Minute)
		os.Exit(0)
	case "linger":
		time.Sleep(3 * time.Second)
		os.Exit(0)
	case "detach", "detach-fail":
		// Like a spooler that leaves a helper running on its output.
		child := exec.Command(os.Args[0], "-test.run=^TestSpoolerHelperProcess$")
		child.Env = append(os.Environ(), "SALLY_SPOOLER_HELPER=linger")
		child.Stdout, child.Stderr = os.Stdout, os.Stderr
		if err := child.Start(); err != nil {
			os.Exit(2)
		}
		fmt.Print("request id is TSC-43 (1 file(s))")
		if os.Getenv("SALLY_SPOOLER_HELPER") == "detach-fail" {
			os.Exit(1)
		}
		os.Exit(0)
	}
}

// stubSpooler counts how many times the stand-in spooler is started.
func stubSpooler(t *testing.T, mode string, starts *int) func(*exec.Cmd) *exec.Cmd {
	t.Helper()
	return func(cmd *exec.Cmd) *exec.Cmd {
		*starts++
		cmd.Env = append(os.Environ(), "SALLY_SPOOLER_HELPER="+mode)
		return cmd
	}
}

func TestRunSpooler(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip("cannot find the test binary")
	}
	args := []string{"-test.run=^TestSpoolerHelperProcess$"}

	t.Run("success is the spooler's own word, once", func(t *testing.T) {
		starts := 0
		out, err := runSpooler(30*time.Second, stubSpooler(t, "ok", &starts), self, args...)
		if err != nil || !strings.Contains(string(out), "request id is TSC-42") || starts != 1 {
			t.Fatalf("err %v, out %q, starts %d", err, out, starts)
		}
	})

	t.Run("a refusal is an error, not a timeout, and is not run again", func(t *testing.T) {
		starts := 0
		out, err := runSpooler(30*time.Second, stubSpooler(t, "fail", &starts), self, args...)
		if err == nil || errors.Is(err, errPrintTimeout) || starts != 1 {
			t.Fatalf("err %v, starts %d", err, starts)
		}
		if !strings.Contains(string(out), "does not exist") {
			t.Fatalf("the spooler's own words are lost: %q", out)
		}
	})

	t.Run("a spooler that hangs is stopped at its timeout and reported as one", func(t *testing.T) {
		starts := 0
		began := time.Now()
		_, err := runSpooler(300*time.Millisecond, stubSpooler(t, "hang", &starts), self, args...)
		if !errors.Is(err, errPrintTimeout) {
			t.Fatalf("err %v, want a timeout", err)
		}
		if took := time.Since(began); took > 20*time.Second {
			t.Fatalf("took %s: the agent hung on the spooler", took)
		}
		if starts != 1 {
			t.Fatalf("started %d times; a job that may be in the queue must not be sent again", starts)
		}
	})

	t.Run("a spooler that exits saying yes is a success even when its output is still held", func(t *testing.T) {
		defer func(d time.Duration) { spoolerWaitDelay = d }(spoolerWaitDelay)
		spoolerWaitDelay = 300 * time.Millisecond
		starts := 0
		out, err := runSpooler(30*time.Second, stubSpooler(t, "detach", &starts), self, args...)
		if err != nil {
			t.Fatalf("err %v: a queued job reported as failed sends an invoice to the browser to print again", err)
		}
		if !strings.Contains(string(out), "request id is TSC-43") || starts != 1 {
			t.Fatalf("out %q, starts %d", out, starts)
		}
	})

	t.Run("one that exits saying no is still a failure", func(t *testing.T) {
		defer func(d time.Duration) { spoolerWaitDelay = d }(spoolerWaitDelay)
		spoolerWaitDelay = 300 * time.Millisecond
		starts := 0
		if _, err := runSpooler(30*time.Second, stubSpooler(t, "detach-fail", &starts), self, args...); err == nil {
			t.Fatal("a failed spooler read as a success")
		}
	})
}

// captureSpooler swaps spoolerRun for a recorder, so each OS's printPDFOS can
// be seen without printing. It returns what was asked for.
type spoolerCall struct {
	timeout time.Duration
	name    string
	args    []string
}

func captureSpooler(t *testing.T, err error) *[]spoolerCall {
	t.Helper()
	var calls []spoolerCall
	saved := spoolerRun
	t.Cleanup(func() { spoolerRun = saved })
	spoolerRun = func(timeout time.Duration, name string, args ...string) ([]byte, error) {
		calls = append(calls, spoolerCall{timeout, name, args})
		return []byte("spooler said so"), err
	}
	return &calls
}

// TestPrintPDFOSRunsLpWithTheJobsOwnTimeout pins macOS's and Linux's printPDFOS:
// lp, lpArgs, and the job's own budget rather than a fixed 60 s.
func TestPrintPDFOSRunsLpWithTheJobsOwnTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows prints through windowsPrint (TestWindowsPrintWiring)")
	}
	calls := captureSpooler(t, nil)
	job := invoiceJob(2, "INV-0001")
	job.timeout = 42 * time.Second
	if err := printPDFOS(&Config{}, job); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 {
		t.Fatalf("%d spooler runs", len(*calls))
	}
	c := (*calls)[0]
	if c.name != "lp" || c.timeout != 42*time.Second || !reflect.DeepEqual(c.args, lpArgs(job)) {
		t.Fatalf("ran %s for %s with %q", c.name, c.timeout, c.args)
	}

	if runtime.GOOS == "darwin" {
		label := labelJob("actual", "straight", 200, 1)
		label.timeout = 195 * time.Second
		if err := printPDFOS(&Config{}, label); err != nil {
			t.Fatal(err)
		}
		c := (*calls)[1]
		if c.timeout != 195*time.Second || !reflect.DeepEqual(c.args, lpArgs(label)) {
			t.Fatalf("label: ran for %s with %q", c.timeout, c.args)
		}
	}

	t.Run("lp's refusal comes back as an error, with its words", func(t *testing.T) {
		calls := captureSpooler(t, fmt.Errorf("%w (42s): signal: killed", errPrintTimeout))
		err := printPDFOS(&Config{}, job)
		if !errors.Is(err, errPrintTimeout) || !strings.Contains(err.Error(), "spooler said so") || len(*calls) != 1 {
			t.Fatalf("err %v, %d runs", err, len(*calls))
		}
	})
}

// TestWindowsPrintWiring pins what printPDFOS on Windows does with the helper
// findHelper found: windowsPrint is all it calls, and it is tested here on
// every OS.
func TestWindowsPrintWiring(t *testing.T) {
	dir := filepath.Join(string(filepath.Separator)+"opt", "Sally Desktop")
	bundled := []string{filepath.Join(dir, "SumatraPDF.exe"), filepath.Join(dir, "helper", "SumatraPDF.exe")}
	shipped := filepath.Join(dir, "SumatraPDF.exe")
	other := filepath.Join(string(filepath.Separator)+"Program Files", "SumatraPDF", "SumatraPDF.exe")
	verbs := 0
	viaVerb := func(string, string) error { verbs++; return nil }
	unavailable := func(error) bool { return false }

	t.Run("a label job runs the shipped helper with its own budget", func(t *testing.T) {
		calls := captureSpooler(t, nil)
		job := labelJob("actual", "straight", 200, 1)
		job.timeout = 195 * time.Second
		if err := windowsPrint(job, shipped, bundled, viaVerb, unavailable); err != nil {
			t.Fatal(err)
		}
		if len(*calls) != 1 {
			t.Fatalf("%d runs", len(*calls))
		}
		c := (*calls)[0]
		if c.name != shipped || c.timeout != 195*time.Second || !reflect.DeepEqual(c.args, sumatraArgs(job)) {
			t.Fatalf("ran %s for %s with %q", c.name, c.timeout, c.args)
		}
	})
	t.Run("a label job refuses a helper found anywhere else", func(t *testing.T) {
		calls := captureSpooler(t, nil)
		err := windowsPrint(labelJob("actual", "auto", 4, 1), other, bundled, viaVerb, unavailable)
		if !errors.Is(err, errNoLabelMedia) || len(*calls) != 0 {
			t.Fatalf("err %v, %d runs", err, len(*calls))
		}
	})
	t.Run("an invoice runs any helper, as before", func(t *testing.T) {
		calls := captureSpooler(t, nil)
		job := invoiceJob(2, "INV-1")
		if err := windowsPrint(job, other, bundled, viaVerb, unavailable); err != nil {
			t.Fatal(err)
		}
		c := (*calls)[0]
		if c.name != other || c.timeout != commandTimeout || !reflect.DeepEqual(c.args, sumatraArgs(job)) {
			t.Fatalf("ran %s for %s with %q", c.name, c.timeout, c.args)
		}
	})
	t.Run("an invoice with no helper takes the printto verb, as before", func(t *testing.T) {
		calls := captureSpooler(t, nil)
		verbs = 0
		if err := windowsPrint(invoiceJob(1, "INV-1"), "", bundled, viaVerb, unavailable); err != nil || verbs != 1 || len(*calls) != 0 {
			t.Fatalf("err %v, verbs %d, runs %d", err, verbs, len(*calls))
		}
	})
	t.Run("the helper's failure comes back once, with its words", func(t *testing.T) {
		calls := captureSpooler(t, errors.New("exit status 1"))
		err := windowsPrint(labelJob("actual", "auto", 4, 1), shipped, bundled, viaVerb, unavailable)
		if err == nil || !strings.Contains(err.Error(), "print helper failed") || !strings.Contains(err.Error(), "spooler said so") || len(*calls) != 1 {
			t.Fatalf("err %v, %d runs", err, len(*calls))
		}
	})
}

// TestWindowsRoute covers how a Windows job reaches the printer: invoices keep
// their order of routes, labels have only the helper Sally Desktop ships, and
// nothing is tried twice.
func TestWindowsRoute(t *testing.T) {
	type calls struct{ helper, verb int }
	run := func(job printJob, helper string, bundled bool, helperErr, verbErr error) (error, calls) {
		var c calls
		err := windowsRoute(job, helper, bundled,
			func(string, printJob) error { c.helper++; return helperErr },
			func(string, string) error { c.verb++; return verbErr },
			func(err error) bool { return strings.Contains(err.Error(), "printto") },
		)
		return err, c
	}
	invoice := invoiceJob(1, "INV-1")
	label := labelJob("actual", "straight", 200, 1)
	spooled := errors.New("print helper failed: exit status 1")
	verbMissing := errors.New("printto verb failed: no application")

	t.Run("an invoice goes to the helper when there is one", func(t *testing.T) {
		if err, c := run(invoice, `C:\Program Files\SumatraPDF\SumatraPDF.exe`, false, nil, nil); err != nil || c != (calls{1, 0}) {
			t.Fatalf("err %v, calls %+v", err, c)
		}
	})
	t.Run("an invoice without a helper tries the printto verb, as before", func(t *testing.T) {
		if err, c := run(invoice, "", false, nil, nil); err != nil || c != (calls{0, 1}) {
			t.Fatalf("err %v, calls %+v", err, c)
		}
		if err, c := run(invoice, "", false, nil, verbMissing); !errors.Is(err, errNoPdfHelper) || c != (calls{0, 1}) {
			t.Fatalf("err %v, calls %+v", err, c)
		}
	})
	t.Run("a helper failure on an invoice is reported, not tried again another way", func(t *testing.T) {
		if err, c := run(invoice, "helper.exe", true, spooled, nil); err != spooled || c != (calls{1, 0}) {
			t.Fatalf("err %v, calls %+v", err, c)
		}
	})
	t.Run("a label job goes to the bundled helper once", func(t *testing.T) {
		if err, c := run(label, "helper.exe", true, nil, nil); err != nil || c != (calls{1, 0}) {
			t.Fatalf("err %v, calls %+v", err, c)
		}
	})
	t.Run("a label job that fails after reaching the helper is not retried or sent another way", func(t *testing.T) {
		err, c := run(label, "helper.exe", true, spooled, nil)
		if err != spooled || c != (calls{1, 0}) {
			t.Fatalf("err %v, calls %+v", err, c)
		}
	})
	t.Run("a label job never takes the printto verb", func(t *testing.T) {
		err, c := run(label, "", false, nil, nil)
		if !errors.Is(err, errNoPdfHelper) || c != (calls{0, 0}) {
			t.Fatalf("err %v, calls %+v", err, c)
		}
	})
	t.Run("a label job refuses a helper Sally Desktop did not ship", func(t *testing.T) {
		err, c := run(label, `C:\Program Files\SumatraPDF\SumatraPDF.exe`, false, nil, nil)
		if !errors.Is(err, errNoLabelMedia) || c != (calls{0, 0}) {
			t.Fatalf("err %v, calls %+v", err, c)
		}
	})
	for _, o := range []printOptions{{Fit: "actual"}, {Rotate: "auto"}, {Pages: 3}} {
		t.Run(fmt.Sprintf("any label parameter keeps the job off the verb (%s)", o), func(t *testing.T) {
			job := invoice
			job.opts = o
			if err, c := run(job, "", false, nil, nil); !errors.Is(err, errNoPdfHelper) || c.verb != 0 {
				t.Fatalf("err %v, calls %+v", err, c)
			}
		})
	}
}

func TestIsBundledHelper(t *testing.T) {
	dir := filepath.Join(string(filepath.Separator)+"opt", "Sally Desktop")
	bundled := []string{"", filepath.Join(dir, "SumatraPDF.exe"), filepath.Join(dir, "helper", "SumatraPDF.exe")}
	cases := []struct {
		helper string
		want   bool
	}{
		{filepath.Join(dir, "SumatraPDF.exe"), true},
		{filepath.Join(dir, "helper", "SumatraPDF.exe"), true},
		{filepath.Join(dir, "sumatrapdf.EXE"), true}, // Windows paths ignore case
		{dir + string(filepath.Separator) + string(filepath.Separator) + "SumatraPDF.exe", true},
		{filepath.Join(dir, "other", "..", "SumatraPDF.exe"), true},
		{filepath.Join(string(filepath.Separator)+"Program Files", "SumatraPDF", "SumatraPDF.exe"), false},
		{filepath.Join(dir, "SumatraPDF-3.3.exe"), false},
		{"", false},
	}
	for _, c := range cases {
		if got := isBundledHelper(c.helper, bundled); got != c.want {
			t.Errorf("isBundledHelper(%q) = %v, want %v", c.helper, got, c.want)
		}
	}
	if isBundledHelper("", []string{""}) {
		t.Error("no helper is never the bundled one")
	}
}

// failingReader gives some bytes and then a read error, like a client that
// goes away or a body over the cap.
type failingReader struct{ sent bool }

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		return copy(p, "%PDF-1.7\n"), nil
	}
	return 0, errors.New("http: request body too large")
}

// patternReader streams n bytes of a PDF-looking body without holding them.
type patternReader struct{ left int64 }

func (p *patternReader) Read(b []byte) (int, error) {
	if p.left <= 0 {
		return 0, io.EOF
	}
	n := len(b)
	if int64(n) > p.left {
		n = int(p.left)
	}
	for i := range b[:n] {
		b[i] = 'x'
	}
	if p.left == patternStart {
		copy(b, "%PDF-1.7\n")
	}
	p.left -= int64(n)
	return n, nil
}

const patternStart = 48 << 20

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func TestSpoolUpload(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp) // os.CreateTemp's directory on macOS and Linux
	t.Setenv("TMP", tmp)    // and on Windows

	t.Run("the body lands in a private file, unchanged", func(t *testing.T) {
		body := []byte("%PDF-1.7\n" + strings.Repeat("label ", 10000))
		path, err := spoolUpload(bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer os.Remove(path)
		got, _ := os.ReadFile(path)
		if !bytes.Equal(got, body) {
			t.Fatal("the spooled file differs from the upload")
		}
		if st, _ := os.Stat(path); !isWindows() && st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, want 0600", st.Mode().Perm())
		}
	})

	t.Run("a body that is not a PDF is said so, and leaves no file", func(t *testing.T) {
		for _, body := range []string{"<html>lots of pages</html>", "%PDF", "", "%PD", "PDF-1.7 "} {
			before, _ := os.ReadDir(tmp)
			path, err := spoolUpload(strings.NewReader(body))
			if !errors.Is(err, errNotPDF) || path != "" {
				t.Fatalf("%q: path %q, err %v", body, path, err)
			}
			if after, _ := os.ReadDir(tmp); len(after) != len(before) {
				t.Fatalf("%q left a file behind", body)
			}
		}
	})

	t.Run("a body that is not a PDF is refused from its first bytes", func(t *testing.T) {
		body := &countingReader{r: io.MultiReader(strings.NewReader("<html>"), &patternReader{left: 32 << 20})}
		if _, err := spoolUpload(body); !errors.Is(err, errNotPDF) {
			t.Fatalf("err %v", err)
		}
		if body.n > 64<<10 {
			t.Fatalf("read %d bytes of a body that was not a PDF before refusing it", body.n)
		}
	})

	t.Run("a read failure is told apart and leaves no file", func(t *testing.T) {
		before, _ := os.ReadDir(tmp)
		_, err := spoolUpload(&failingReader{})
		if !errors.Is(err, errUploadRead) {
			t.Fatalf("err %v, want errUploadRead", err)
		}
		after, _ := os.ReadDir(tmp)
		if len(after) != len(before) {
			t.Fatalf("a failed upload left a file behind: %d files, was %d", len(after), len(before))
		}
	})

	t.Run("a long run streams to disk instead of sitting in memory", func(t *testing.T) {
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		path, err := spoolUpload(&patternReader{left: patternStart})
		runtime.ReadMemStats(&m1)
		if err != nil {
			t.Fatal(err)
		}
		defer os.Remove(path)
		if st, _ := os.Stat(path); st.Size() != patternStart {
			t.Fatalf("spooled %d bytes, want %d", st.Size(), patternStart)
		}
		if grew := m1.TotalAlloc - m0.TotalAlloc; grew > 8<<20 {
			t.Fatalf("allocated %d MiB for a %d MiB upload: the body was held in memory", grew>>20, patternStart>>20)
		}
	})
}
