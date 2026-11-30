package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fileHostFixture(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	s := testServer(t)
	addAccount(s, "alice", "a long password")
	fh, err := newFileHost(s, t.TempDir(), "https://irc.test/upload", 1, 30, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.filehost = fh
	ts := httptest.NewServer(webMux(http.NotFoundHandler(), fh))
	t.Cleanup(ts.Close)
	return s, ts
}

func postUpload(t *testing.T, base, user, pass, ctype, name, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, base+"/upload", strings.NewReader(body))
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	req.Header.Set("Origin", "https://webclient.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func TestFileHostUploadAndServe(t *testing.T) {
	s, ts := fileHostFixture(t)

	req, _ := http.NewRequest(http.MethodOptions, ts.URL+"/upload", nil)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusNoContent || !strings.Contains(resp.Header.Get("Allow"), "POST") {
		t.Errorf("OPTIONS: %d %v", resp.StatusCode, resp.Header)
	}

	if r := postUpload(t, ts.URL, "alice", "wrong", "image/png", "a.png", "x"); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("bad password: %d", r.StatusCode)
	}
	r := postUpload(t, ts.URL, "alice", "a long password", "image/png", "cat.png", "PNGDATA")
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("upload: %d", r.StatusCode)
	}
	loc := r.Header.Get("Location")
	if !strings.HasPrefix(loc, "/upload/") || !strings.HasSuffix(loc, ".png") {
		t.Fatalf("Location %q", loc)
	}
	if r.Header.Get("Access-Control-Expose-Headers") != "Location" {
		t.Errorf("CORS: %v", r.Header)
	}

	got, err := http.Get(ts.URL + loc)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(got.Body)
	got.Body.Close()
	if string(b) != "PNGDATA" || got.Header.Get("Content-Type") != "image/png" || got.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("GET: %q %v", b, got.Header)
	}
	head, _ := http.Head(ts.URL + loc)
	if head.StatusCode != http.StatusOK {
		t.Errorf("HEAD: %d", head.StatusCode)
	}

	// HTML cannot be served as a page of this origin.
	r = postUpload(t, ts.URL, "alice", "a long password", "text/html", "x.html", "<script>alert(1)</script>")
	got, _ = http.Get(ts.URL + r.Header.Get("Location"))
	got.Body.Close()
	if got.Header.Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(got.Header.Get("Content-Disposition"), "attachment") ||
		!strings.Contains(got.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("HTML served unsafely: %v", got.Header)
	}

	// Too big: the limit is 1 MB here.
	if r := postUpload(t, ts.URL, "alice", "a long password", "image/png", "big.png", strings.Repeat("z", 1<<20+1)); r.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized: %d", r.StatusCode)
	}
	if r, _ := http.Get(ts.URL + "/upload/../../etc/passwd"); r.StatusCode != http.StatusNotFound {
		t.Errorf("path traversal: %d", r.StatusCode)
	}

	// Expiry removes it.
	s.filehost.expire(time.Now().Add(31 * 24 * time.Hour))
	if r, _ := http.Get(ts.URL + loc); r.StatusCode != http.StatusNotFound {
		t.Errorf("after expiry: %d", r.StatusCode)
	}
}

func TestFileHostISupport(t *testing.T) {
	s, _ := fileHostFixture(t)
	c := connect(t, s)
	c.send("NICK z")
	c.send("USER z 0 * :z")
	if got := c.until(" 422 "); !containsLine(got, "soju.im/FILEHOST=https://irc.test/upload") {
		t.Errorf("005 lacks FILEHOST: %v", got)
	}
}
