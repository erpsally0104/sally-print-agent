package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

/*
Labels through /v1/print and /v1/ping: what Sally's barcode labels page relies
on (erp-sally apps/web/src/lib/print-agent.ts and print-pdf.ts, and
docs/barcodes.md D15). The command lines themselves are in printjob_test.go.
*/

// labelServer is a test server that keeps every job it is asked to spool.
func labelServer(t *testing.T, printErr error) (*server, *[]printJob) {
	t.Helper()
	s, _ := newTestServer(t, []Printer{
		{Name: "Office Laser", IsDefault: true},
		{Name: "TSC TE244"},
	}, nil)
	var jobs []printJob
	s.printPDF = func(_ *Config, job printJob) error {
		jobs = append(jobs, job)
		return printErr
	}
	// A clock that stands still, so a job's budget is exact.
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return t0 }
	return s, &jobs
}

func postPrint(s *server, query string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/print?"+query, pdfBody())
	req.Header.Set("Origin", "https://sallyerp.in")
	req.Header.Set("Content-Type", "application/pdf")
	req.Header.Set(tokenHeader, "test-token")
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	return rec
}

func pingFeatures(t *testing.T, s *server) (raw json.RawMessage, list []string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
	req.Header.Set("Origin", "https://sallyerp.in")
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	var body map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("ping: %v", err)
	}
	raw = body["features"]
	_ = json.Unmarshal(raw, &list)
	return raw, list
}

func TestPingListsLabelMediaOnlyWhereLabelsPrintAsAsked(t *testing.T) {
	t.Run("listed where labels print at actual size", func(t *testing.T) {
		s, _ := labelServer(t, nil)
		if _, got := pingFeatures(t, s); !reflect.DeepEqual(got, []string{"label-media"}) {
			t.Fatalf("features %q, want [label-media]", got)
		}
	})
	t.Run("an empty list, not a missing one, where they do not", func(t *testing.T) {
		s, _ := labelServer(t, nil)
		s.labelMediaFn = func(*Config) bool { return false }
		raw, _ := pingFeatures(t, s)
		if string(raw) != "[]" {
			t.Fatalf("features %s, want []", raw)
		}
	})
	t.Run("not listed on a machine that cannot print at all", func(t *testing.T) {
		s, _ := labelServer(t, nil)
		s.canPrintFn = func(*Config) bool { return false }
		if _, got := pingFeatures(t, s); len(got) != 0 {
			t.Fatalf("features %q, want none", got)
		}
	})
}

// TestLabelMediaOnThisPlatform pins what each build says about itself: macOS
// whenever lp is there, Linux never. (Windows depends on the bundled helper;
// windowsRoute and isBundledHelper are tested on every OS.)
func TestLabelMediaOnThisPlatform(t *testing.T) {
	cfg := &Config{}
	switch runtime.GOOS {
	case "darwin":
		if labelMediaOS(cfg) != canPrintOS(cfg) {
			t.Fatal("macOS prints labels wherever lp is")
		}
	case "windows":
		t.Skip("depends on the helper beside the binary")
	default:
		if labelMediaOS(cfg) {
			t.Fatal("this build must not offer labels: its CUPS filters are unchecked")
		}
		if err := printPDFOS(cfg, labelJob("actual", "straight", 1, 1)); !errors.Is(err, errNoLabelMedia) {
			t.Fatalf("a label job here must be refused, got %v", err)
		}
	}
	if note := labelNote(cfg); note == "" {
		t.Fatal("the status page needs a line about labels")
	}
}

func TestPrintHandsLabelOptionsToTheSpooler(t *testing.T) {
	s, jobs := labelServer(t, nil)
	rec := postPrint(s, "printer=tsc+te244&job=Labels+1-200&fit=actual&rotate=straight&pages=200")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if len(*jobs) != 1 {
		t.Fatalf("%d jobs spooled", len(*jobs))
	}
	job := (*jobs)[0]
	if job.printer != "TSC TE244" {
		t.Fatalf("printer %q: the OS's own spelling must reach the command line", job.printer)
	}
	if want := (printOptions{Fit: "actual", Rotate: "straight", Pages: 200}); job.opts != want {
		t.Fatalf("opts %+v, want %+v", job.opts, want)
	}
	if job.timeout != 255*time.Second {
		t.Fatalf("timeout %s, want 255s for 200 pages", job.timeout)
	}
	if job.copies != 1 || job.jobName != "Labels 1-200" {
		t.Fatalf("copies %d, job %q", job.copies, job.jobName)
	}

	t.Run("an invoice still spools as it always has", func(t *testing.T) {
		s, jobs := labelServer(t, nil)
		if rec := postPrint(s, "printer=Office+Laser&copies=2&job=INV-0001"); rec.Code != http.StatusOK {
			t.Fatalf("status %d", rec.Code)
		}
		job := (*jobs)[0]
		if job.opts != (printOptions{}) || job.timeout != commandTimeout || job.copies != 2 {
			t.Fatalf("job %+v", job)
		}
	})
	t.Run("an invoice to the default printer still needs no name", func(t *testing.T) {
		s, jobs := labelServer(t, nil)
		if rec := postPrint(s, "job=INV-0002"); rec.Code != http.StatusOK || (*jobs)[0].printer != "Office Laser" {
			t.Fatalf("status %d, jobs %+v", rec.Code, *jobs)
		}
	})
}

func TestPrintRefusesUnknownLabelValues(t *testing.T) {
	for _, q := range []string{
		"printer=TSC+TE244&fit=fill",
		"printer=TSC+TE244&fit=actual&rotate=sideways",
		"printer=TSC+TE244&fit=actual&pages=0",
		"printer=TSC+TE244&fit=actual&pages=lots",
		"printer=TSC+TE244&rotate=auto&rotate=straight",
	} {
		t.Run(q, func(t *testing.T) {
			s, jobs := labelServer(t, nil)
			rec := postPrint(s, q)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400", rec.Code)
			}
			var body map[string]any
			json.Unmarshal(rec.Body.Bytes(), &body)
			msg, _ := body["error"].(string)
			if !strings.Contains(msg, "must be") && !strings.Contains(msg, "give it once") {
				t.Fatalf("the refusal should say what is wrong: %q", msg)
			}
			if len(*jobs) != 0 {
				t.Fatal("nothing should have been spooled")
			}
			if n := len(s.limiter.times); n != 0 {
				t.Fatalf("a refused request used %d of the rate limit", n)
			}
		})
	}
}

func TestLabelJobsNeverGoToAnUnnamedPrinter(t *testing.T) {
	for _, q := range []string{"fit=actual&rotate=auto&pages=1", "printer=&fit=actual", "printer=++&rotate=straight", "pages=4"} {
		t.Run(q, func(t *testing.T) {
			s, jobs := labelServer(t, nil)
			rec := postPrint(s, q)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "never go to the default printer") {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			if len(*jobs) != 0 {
				t.Fatal("labels went to the default printer")
			}
		})
	}
}

func TestLabelJobsRefusedWhereLabelMediaIsNot(t *testing.T) {
	s, jobs := labelServer(t, nil)
	s.labelMediaFn = func(*Config) bool { return false }
	rec := postPrint(s, "printer=TSC+TE244&fit=actual&rotate=auto&pages=1")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", rec.Code)
	}
	var body map[string]any
	json.Unmarshal(rec.Body.Bytes(), &body)
	if body["code"] != "no_label_media" {
		t.Fatalf("code %v", body["code"])
	}
	if len(*jobs) != 0 {
		t.Fatal("a label job printed on a machine that would shrink or turn it")
	}
	// Invoices are not affected.
	if rec := postPrint(s, "printer=Office+Laser"); rec.Code != http.StatusOK {
		t.Fatalf("invoice: status %d", rec.Code)
	}
}

// TestNoSecondAttempt: once a job has gone to the spooler, a failure or a
// timeout is reported as such and nothing is tried again, so a job that did
// reach the queue cannot print twice.
func TestNoSecondAttempt(t *testing.T) {
	timeout := fmt.Errorf("lp failed: %w (255s): signal: killed", errPrintTimeout)
	refused := errors.New("lp failed: exit status 1: lp: Unable to print")
	cases := []struct {
		name, query string
		err         error
		status      int
		says        string
	}{
		{"a label timeout", "printer=TSC+TE244&fit=actual&rotate=straight&pages=200", timeout, http.StatusGatewayTimeout, "did not take the labels within 255 seconds"},
		{"a label refusal", "printer=TSC+TE244&fit=actual&rotate=auto&pages=4", refused, http.StatusInternalServerError, "the printer rejected the job"},
		{"a helper Sally Desktop did not ship", "printer=TSC+TE244&fit=actual&pages=4", errNoLabelMedia, http.StatusServiceUnavailable, "cannot print through Sally Desktop"},
		// Invoices answer exactly as before, a timeout included.
		{"an invoice timeout", "printer=Office+Laser&job=INV-1", timeout, http.StatusInternalServerError, "the printer rejected the job"},
		{"an invoice refusal", "printer=Office+Laser&job=INV-1", refused, http.StatusInternalServerError, "the printer rejected the job"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, jobs := labelServer(t, c.err)
			rec := postPrint(s, c.query)
			if rec.Code != c.status || !strings.Contains(rec.Body.String(), c.says) {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			if strings.Contains(rec.Body.String(), `"ok":true`) {
				t.Fatal("a failure must never read as printed")
			}
			if len(*jobs) != 1 {
				t.Fatalf("spooled %d times; a job is sent to the spooler once", len(*jobs))
			}
		})
	}
}

// TestLabelRunKeepsTheConnectionOpen: Sally waits up to ten minutes for a long
// run, and the server's write timeout (90 s in main.go) is shorter. A label job
// holds its connection open for as long as its spooler may take.
func TestLabelRunKeepsTheConnectionOpen(t *testing.T) {
	s, _ := labelServer(t, nil)
	s.printPDF = func(*Config, printJob) error {
		time.Sleep(time.Second) // a spooler slower than the server's write limit
		return nil
	}
	srv := httptest.NewUnstartedServer(s.routes())
	srv.Config.WriteTimeout = 250 * time.Millisecond
	srv.Config.ReadTimeout = 5 * time.Second
	srv.Start()
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/print?printer=TSC+TE244&fit=actual&rotate=auto&pages=200", pdfBody())
	req.Header.Set("Content-Type", "application/pdf")
	req.Header.Set(tokenHeader, "test-token")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("the reply was cut off: %v", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("status %d, err %v: %s", res.StatusCode, err, body)
	}
}

// bigBody is a PDF-looking body one byte over the upload cap.
type bigBody struct{ left int64 }

func (b *bigBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > b.left {
		n = b.left
	}
	for i := range p[:n] {
		p[i] = ' '
	}
	if b.left == maxUploadBytes+1 {
		copy(p, "%PDF-1.7\n")
	}
	b.left -= n
	return int(n), nil
}

func TestUploadLimitsAreUnchanged(t *testing.T) {
	t.Run("too large", func(t *testing.T) {
		s, jobs := labelServer(t, nil)
		req := httptest.NewRequest(http.MethodPost, "/v1/print?printer=TSC+TE244&fit=actual&pages=4", &bigBody{left: maxUploadBytes + 1})
		req.Header.Set("Origin", "https://sallyerp.in")
		req.Header.Set("Content-Type", "application/pdf")
		req.Header.Set(tokenHeader, "test-token")
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge || len(*jobs) != 0 {
			t.Fatalf("status %d, %d jobs", rec.Code, len(*jobs))
		}
	})
	t.Run("not a PDF", func(t *testing.T) {
		s, jobs := labelServer(t, nil)
		req := httptest.NewRequest(http.MethodPost, "/v1/print?printer=TSC+TE244&fit=actual&pages=4", strings.NewReader("<html>"))
		req.Header.Set("Origin", "https://sallyerp.in")
		req.Header.Set("Content-Type", "application/pdf")
		req.Header.Set(tokenHeader, "test-token")
		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || len(*jobs) != 0 {
			t.Fatalf("status %d, %d jobs", rec.Code, len(*jobs))
		}
	})
}

func TestStatusPageSaysHowLabelsPrint(t *testing.T) {
	page := func(s *server) string {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = "127.0.0.1:17777"
		rec := serve(s, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d", rec.Code)
		}
		return rec.Body.String()
	}
	always := []string{
		"<h2>Labels</h2>",
		"Settings &rarr; Barcodes &amp; Labels",
		"prints label A as the printer turns it and label B never turned",
	}

	s, _ := labelServer(t, nil)
	got := page(s)
	for _, want := range append(always, "print through Sally Desktop at their actual size") {
		if !strings.Contains(got, want) {
			t.Errorf("page lacks %q", want)
		}
	}

	s.labelMediaFn = func(*Config) bool { return false }
	got = page(s)
	for _, want := range always {
		if !strings.Contains(got, want) {
			t.Errorf("without labels, page lacks %q", want)
		}
	}
	if strings.Contains(got, "print through Sally Desktop at their actual size") {
		t.Error("the page claims labels print here when they do not")
	}
}

// TestLabelJobsCountAgainstTheRateLimit: labels use the same thirty-a-minute
// limit as every other job.
func TestLabelJobsCountAgainstTheRateLimit(t *testing.T) {
	s, jobs := labelServer(t, nil)
	s.limiter = newRateLimiter(1, time.Minute)
	if rec := postPrint(s, "printer=TSC+TE244&fit=actual&rotate=auto&pages=4"); rec.Code != http.StatusOK {
		t.Fatalf("first: status %d", rec.Code)
	}
	rec := postPrint(s, "printer=TSC+TE244&fit=actual&rotate=auto&pages=4")
	if rec.Code != http.StatusTooManyRequests || len(*jobs) != 1 {
		t.Fatalf("second: status %d, %d jobs", rec.Code, len(*jobs))
	}
}

// TestLabelJobToAPrinterNotInstalledIsRefused: a named printer that is not
// there is refused, never swapped for the default.
func TestLabelJobToAPrinterNotInstalledIsRefused(t *testing.T) {
	s, jobs := labelServer(t, nil)
	rec := postPrint(s, "printer=Zebra+GK420&fit=actual&rotate=straight&pages=4")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "not installed") {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if len(*jobs) != 0 {
		t.Fatalf("printed to %q instead", (*jobs)[0].printer)
	}
}

// TestBudgetCountsFromArrival: Sally's wait started before the upload and the
// printer list, so what they take comes out of the spooler's time; a job with
// too little left is not printed at all.
func TestBudgetCountsFromArrival(t *testing.T) {
	slowList := func(s *server, took time.Duration) {
		clock := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
		s.now = func() time.Time { return clock }
		s.listPrinters = func() ([]Printer, error) {
			clock = clock.Add(took)
			return []Printer{{Name: "Office Laser", IsDefault: true}, {Name: "TSC TE244"}}, nil
		}
	}

	t.Run("a 200-label part after a 60 s printer list", func(t *testing.T) {
		s, jobs := labelServer(t, nil)
		slowList(s, 60*time.Second)
		if rec := postPrint(s, "printer=TSC+TE244&fit=actual&rotate=auto&pages=200"); rec.Code != http.StatusOK {
			t.Fatalf("status %d", rec.Code)
		}
		if got := (*jobs)[0].timeout; got != 195*time.Second {
			t.Fatalf("spooler budget %s, want 195s (260s wait - 60s list - 5s)", got)
		}
	})
	t.Run("one label after a 60 s printer list is not printed", func(t *testing.T) {
		s, jobs := labelServer(t, nil)
		slowList(s, 60*time.Second)
		rec := postPrint(s, "printer=TSC+TE244&fit=actual&rotate=auto&pages=1")
		if rec.Code != http.StatusGatewayTimeout || !strings.Contains(rec.Body.String(), "nothing was printed") {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		if len(*jobs) != 0 {
			t.Fatal("a job Sally had stopped waiting for was printed")
		}
	})
	t.Run("an invoice keeps its 60 s", func(t *testing.T) {
		s, jobs := labelServer(t, nil)
		slowList(s, 50*time.Second)
		if rec := postPrint(s, "printer=Office+Laser&job=INV-1"); rec.Code != http.StatusOK || (*jobs)[0].timeout != commandTimeout {
			t.Fatalf("status %d, jobs %+v", rec.Code, *jobs)
		}
	})
}

// TestNotAPDFIsRefusedFromItsFirstBytes: the rest of such a body is never read
// or written to disk.
func TestNotAPDFIsRefusedFromItsFirstBytes(t *testing.T) {
	s, jobs := labelServer(t, nil)
	body := &countingReader{r: io.MultiReader(strings.NewReader("<html>"), &patternReader{left: 32 << 20})}
	req := httptest.NewRequest(http.MethodPost, "/v1/print?printer=Office+Laser", body)
	req.Header.Set("Origin", "https://sallyerp.in")
	req.Header.Set("Content-Type", "application/pdf")
	req.Header.Set(tokenHeader, "test-token")
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "that is not a PDF") || len(*jobs) != 0 {
		t.Fatalf("status %d, %d jobs: %s", rec.Code, len(*jobs), rec.Body)
	}
	if body.n > 64<<10 {
		t.Fatalf("read %d bytes before refusing", body.n)
	}
}

// TestTheReplyIsKeptOnlyForAcceptedJobs: the connection is held open once a job
// is accepted, invoices included, and never for a request refused on the way.
func TestTheReplyIsKeptOnlyForAcceptedJobs(t *testing.T) {
	type held struct{ d []time.Duration }
	watch := func(s *server) *held {
		h := &held{}
		s.holdOpen = func(_ http.ResponseWriter, d time.Duration) { h.d = append(h.d, d) }
		return h
	}

	refused := []struct {
		name, query, contentType, token string
		body                            io.Reader
	}{
		{"no token", "printer=Office+Laser", "application/pdf", "", pdfBody()},
		{"wrong content type", "printer=Office+Laser", "text/plain", "test-token", pdfBody()},
		{"a bad label value", "printer=TSC+TE244&fit=fill", "application/pdf", "test-token", pdfBody()},
		{"labels with no printer", "fit=actual&pages=4", "application/pdf", "test-token", pdfBody()},
		{"not a PDF", "printer=Office+Laser", "application/pdf", "test-token", strings.NewReader("<html>")},
		{"a printer not installed", "printer=Zebra+GK420", "application/pdf", "test-token", pdfBody()},
	}
	for _, c := range refused {
		t.Run(c.name, func(t *testing.T) {
			s, _ := labelServer(t, nil)
			h := watch(s)
			req := httptest.NewRequest(http.MethodPost, "/v1/print?"+c.query, c.body)
			req.Header.Set("Origin", "https://sallyerp.in")
			req.Header.Set("Content-Type", c.contentType)
			if c.token != "" {
				req.Header.Set(tokenHeader, c.token)
			}
			rec := httptest.NewRecorder()
			s.routes().ServeHTTP(rec, req)
			if rec.Code == http.StatusOK || len(h.d) != 0 {
				t.Fatalf("status %d, held open %d times", rec.Code, len(h.d))
			}
		})
	}
	t.Run("rate limited", func(t *testing.T) {
		s, _ := labelServer(t, nil)
		h := watch(s)
		s.limiter = newRateLimiter(0, time.Minute)
		if rec := postPrint(s, "printer=Office+Laser"); rec.Code != http.StatusTooManyRequests || len(h.d) != 0 {
			t.Fatalf("status %d, held open %d times", rec.Code, len(h.d))
		}
	})
	t.Run("labels where label-media is not", func(t *testing.T) {
		s, _ := labelServer(t, nil)
		h := watch(s)
		s.labelMediaFn = func(*Config) bool { return false }
		if rec := postPrint(s, "printer=TSC+TE244&fit=actual&pages=4"); rec.Code != http.StatusServiceUnavailable || len(h.d) != 0 {
			t.Fatalf("status %d, held open %d times", rec.Code, len(h.d))
		}
	})

	t.Run("an accepted invoice, for its spooler time and the reply", func(t *testing.T) {
		s, _ := labelServer(t, nil)
		h := watch(s)
		if rec := postPrint(s, "printer=Office+Laser&job=INV-1"); rec.Code != http.StatusOK {
			t.Fatalf("status %d", rec.Code)
		}
		if !reflect.DeepEqual(h.d, []time.Duration{commandTimeout + replyGrace}) {
			t.Fatalf("held open %v", h.d)
		}
	})
	t.Run("an accepted label run, for its budget and the reply", func(t *testing.T) {
		s, _ := labelServer(t, nil)
		h := watch(s)
		if rec := postPrint(s, "printer=TSC+TE244&fit=actual&rotate=auto&pages=200"); rec.Code != http.StatusOK {
			t.Fatalf("status %d", rec.Code)
		}
		if !reflect.DeepEqual(h.d, []time.Duration{255*time.Second + replyGrace}) {
			t.Fatalf("held open %v", h.d)
		}
	})
}

// TestInvoiceReplyOutlastsTheWriteTimeout: an invoice whose printer list and
// spooler outlast the server's write timeout (90 s in main.go) still gets its
// answer, so the browser has no lost reply to send again.
func TestInvoiceReplyOutlastsTheWriteTimeout(t *testing.T) {
	s, _ := labelServer(t, nil)
	s.printPDF = func(*Config, printJob) error {
		time.Sleep(time.Second)
		return nil
	}
	srv := httptest.NewUnstartedServer(s.routes())
	srv.Config.WriteTimeout = 250 * time.Millisecond
	srv.Config.ReadTimeout = 5 * time.Second
	srv.Start()
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/print?printer=Office+Laser&job=INV-1", pdfBody())
	req.Header.Set("Content-Type", "application/pdf")
	req.Header.Set(tokenHeader, "test-token")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("the reply was lost: %v", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("status %d, err %v: %s", res.StatusCode, err, body)
	}
}

// TestSlowUploadStaysBoundByTheReadTimeout: keeping a connection open starts
// only after the whole upload, so a body that trickles in is still cut off by
// the server's read timeout.
func TestSlowUploadStaysBoundByTheReadTimeout(t *testing.T) {
	s, jobs := labelServer(t, nil)
	srv := httptest.NewUnstartedServer(s.routes())
	srv.Config.ReadTimeout = 300 * time.Millisecond
	srv.Config.WriteTimeout = 5 * time.Second
	srv.Start()
	defer srv.Close()

	pr, pw := io.Pipe()
	go func() {
		pw.Write([]byte("%PDF-1.7\n"))
		time.Sleep(time.Second)
		pw.Write([]byte("the rest, too late\n"))
		pw.Close()
	}()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/print?printer=Office+Laser&job=INV-1", pr)
	req.Header.Set("Content-Type", "application/pdf")
	req.Header.Set(tokenHeader, "test-token")
	res, err := srv.Client().Do(req)
	if err == nil {
		res.Body.Close()
		if res.StatusCode == http.StatusOK {
			t.Fatal("a body that trickled in past the read timeout was printed")
		}
	}
	pr.CloseWithError(errors.New("test over"))
	if len(*jobs) != 0 {
		t.Fatalf("%d jobs spooled", len(*jobs))
	}
}

// TestTheTempFileIsAlwaysRemoved: the spooled copy is there while the spooler
// runs and gone afterwards, whatever the outcome.
func TestTheTempFileIsAlwaysRemoved(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp)
	cases := []struct {
		name, query string
		err         error
		status      int
	}{
		{"printed", "printer=Office+Laser&job=INV-1", nil, http.StatusOK},
		{"a label run printed", "printer=TSC+TE244&fit=actual&rotate=auto&pages=4", nil, http.StatusOK},
		{"the printer rejected it", "printer=Office+Laser", errors.New("lp failed"), http.StatusInternalServerError},
		{"a label timeout", "printer=TSC+TE244&fit=actual&pages=4", fmt.Errorf("%w (59s)", errPrintTimeout), http.StatusGatewayTimeout},
		{"no PDF helper", "printer=Office+Laser", errNoPdfHelper, http.StatusServiceUnavailable},
		{"a printer not installed", "printer=Zebra+GK420", nil, http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, _ := labelServer(t, nil)
			sawFile := false
			s.printPDF = func(_ *Config, job printJob) error {
				_, err := os.Stat(job.path)
				sawFile = err == nil
				return c.err
			}
			if rec := postPrint(s, c.query); rec.Code != c.status {
				t.Fatalf("status %d, want %d", rec.Code, c.status)
			}
			if c.status != http.StatusBadRequest && !sawFile {
				t.Fatal("the spooler was not given the file")
			}
			if left, _ := os.ReadDir(tmp); len(left) != 0 {
				t.Fatalf("left behind: %s", left[0].Name())
			}
		})
	}
}
