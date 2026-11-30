package main

// soju.im/FILEHOST (soju doc/ext/filehost.md): an upload endpoint for
// logged-in users, so a file can be shared as a link. It is the fallback for
// what the DCC relay cannot carry: channels, federated users, Tor users,
// people who are offline.
//
// Served on the WebSocket listener (--ws-addr) under /upload. POST takes a
// file, authenticated with HTTP Basic and the IRC account's password, and
// answers 201 with its Location; GET and HEAD serve it. The spec leaves the
// rest to the server, so: at most --filehost-max-mb per file and ten times
// that per account, kept --filehost-days, and served so that nothing
// uploaded can run as a page of this origin (nosniff, a sandboxing CSP, and
// anything but images, audio, video and plain text as a download).

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type upload struct {
	ID       string    `json:"id"`
	Account  string    `json:"account"`
	Type     string    `json:"type"`
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	Uploaded time.Time `json:"uploaded"`
}

// FileHost stores uploads in dir.
type FileHost struct {
	server    *Server
	dir       string
	publicURL string // advertised as soju.im/FILEHOST
	maxBytes  int64
	quota     int64 // per account
	keep      time.Duration
	origins   []string

	mu    sync.Mutex
	index map[string]*upload
}

var uploadID = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

func newFileHost(s *Server, dir, publicURL string, maxMB int, days int, origins []string) (*FileHost, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f := &FileHost{server: s, dir: dir, publicURL: publicURL, maxBytes: int64(maxMB) << 20,
		quota: int64(maxMB) << 20 * 10, keep: time.Duration(days) * 24 * time.Hour,
		origins: origins, index: map[string]*upload{}}
	if data, err := os.ReadFile(filepath.Join(dir, "index.json")); err == nil {
		var list []*upload
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, err
		}
		for _, u := range list {
			f.index[u.ID] = u
		}
	}
	go f.expireLoop()
	return f, nil
}

func (f *FileHost) saveLocked() {
	list := make([]*upload, 0, len(f.index))
	for _, u := range f.index {
		list = append(list, u)
	}
	data, _ := json.Marshal(list)
	p := filepath.Join(f.dir, "index.json")
	if err := os.WriteFile(p+".tmp", data, 0o600); err == nil {
		_ = os.Rename(p+".tmp", p)
	}
}

func (f *FileHost) expireLoop() {
	for {
		f.expire(time.Now())
		time.Sleep(time.Hour)
	}
}

func (f *FileHost) expire(now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	changed := false
	for id, u := range f.index {
		if now.Sub(u.Uploaded) > f.keep {
			_ = os.Remove(filepath.Join(f.dir, id))
			delete(f.index, id)
			changed = true
		}
	}
	if changed {
		f.saveLocked()
	}
}

func (f *FileHost) usedBy(account string) int64 {
	var n int64
	for _, u := range f.index {
		if strings.EqualFold(u.Account, account) {
			n += u.Size
		}
	}
	return n
}

func (f *FileHost) cors(rw http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return
	}
	allowed := len(f.origins) == 0
	for _, o := range f.origins {
		allowed = allowed || strings.EqualFold(o, origin)
	}
	if !allowed {
		return
	}
	h := rw.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Vary", "Origin")
	h.Set("Access-Control-Allow-Methods", "OPTIONS, POST, GET, HEAD")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Content-Disposition")
	h.Set("Access-Control-Expose-Headers", "Location")
}

// ServeHTTP handles /upload and /upload/<id>.
func (f *FileHost) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	f.cors(rw, r)
	rest := strings.TrimPrefix(r.URL.Path, "/upload")
	switch {
	case rest == "" || rest == "/":
		switch r.Method {
		case http.MethodOptions:
			rw.Header().Set("Allow", "OPTIONS, POST")
			rw.WriteHeader(http.StatusNoContent)
		case http.MethodPost:
			f.post(rw, r)
		default:
			rw.Header().Set("Allow", "OPTIONS, POST")
			http.Error(rw, "upload with POST", http.StatusMethodNotAllowed)
		}
	case strings.HasPrefix(rest, "/"):
		if r.Method == http.MethodOptions {
			rw.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(rw, "GET or HEAD", http.StatusMethodNotAllowed)
			return
		}
		f.serve(rw, r, strings.TrimSuffix(strings.SplitN(rest[1:], ".", 2)[0], "/"))
	default:
		http.NotFound(rw, r)
	}
}

func (f *FileHost) post(rw http.ResponseWriter, r *http.Request) {
	user, pass, ok := r.BasicAuth()
	acct := f.server.ircv3.accounts.GetByName(user)
	if !ok || acct == nil || !acct.checkPassword(pass) {
		rw.Header().Set("WWW-Authenticate", `Basic realm="`+f.server.name+`"`)
		http.Error(rw, "log in with your IRC account", http.StatusUnauthorized)
		return
	}
	if r.ContentLength > f.maxBytes {
		http.Error(rw, fmt.Sprintf("files are limited to %d MB", f.maxBytes>>20), http.StatusRequestEntityTooLarge)
		return
	}
	ctype := r.Header.Get("Content-Type")
	if mt, _, err := mime.ParseMediaType(ctype); err == nil {
		ctype = mt
	} else {
		ctype = "application/octet-stream"
	}
	name := "file"
	if _, params, err := mime.ParseMediaType(r.Header.Get("Content-Disposition")); err == nil && params["filename"] != "" {
		name = filepath.Base(params["filename"])
	}

	idb := make([]byte, 16)
	if _, err := rand.Read(idb); err != nil {
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	id := b64url.EncodeToString(idb)
	path := filepath.Join(f.dir, id)
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		http.Error(rw, "internal error", http.StatusInternalServerError)
		return
	}
	n, err := io.Copy(out, io.LimitReader(r.Body, f.maxBytes+1))
	out.Close()
	if err != nil || n > f.maxBytes {
		os.Remove(path)
		if n > f.maxBytes {
			http.Error(rw, fmt.Sprintf("files are limited to %d MB", f.maxBytes>>20), http.StatusRequestEntityTooLarge)
		} else {
			http.Error(rw, "upload interrupted", http.StatusBadRequest)
		}
		return
	}

	f.mu.Lock()
	if f.usedBy(acct.Name)+n > f.quota {
		f.mu.Unlock()
		os.Remove(path)
		http.Error(rw, "your upload quota is full", http.StatusInsufficientStorage)
		return
	}
	f.index[id] = &upload{ID: id, Account: acct.Name, Type: ctype, Name: name, Size: n, Uploaded: time.Now()}
	f.saveLocked()
	f.mu.Unlock()

	ext := strings.ToLower(filepath.Ext(name))
	if len(ext) > 10 || strings.ContainsAny(ext, "/?#") {
		ext = ""
	}
	rw.Header().Set("Location", "/upload/"+id+ext)
	rw.WriteHeader(http.StatusCreated)
}

// inline reports whether a type is shown in the browser rather than saved.
func inline(ctype string) bool {
	if ctype == "image/svg+xml" {
		return false // SVG can carry script
	}
	return strings.HasPrefix(ctype, "image/") || strings.HasPrefix(ctype, "video/") ||
		strings.HasPrefix(ctype, "audio/") || ctype == "text/plain"
}

func (f *FileHost) serve(rw http.ResponseWriter, r *http.Request, id string) {
	if !uploadID.MatchString(id) {
		http.NotFound(rw, r)
		return
	}
	f.mu.Lock()
	u := f.index[id]
	f.mu.Unlock()
	if u == nil {
		http.NotFound(rw, r)
		return
	}
	file, err := os.Open(filepath.Join(f.dir, id))
	if err != nil {
		http.NotFound(rw, r)
		return
	}
	defer file.Close()
	h := rw.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'; sandbox")
	h.Set("Cache-Control", "public, max-age=86400, immutable")
	disp := "attachment"
	ctype := u.Type
	if inline(ctype) {
		disp = "inline"
		if ctype == "text/plain" {
			ctype = "text/plain; charset=utf-8"
		}
	} else {
		ctype = "application/octet-stream"
	}
	h.Set("Content-Type", ctype)
	h.Set("Content-Disposition", mime.FormatMediaType(disp, map[string]string{"filename": u.Name}))
	http.ServeContent(rw, r, "", u.Uploaded, file)
}

// webMux serves the WebSocket endpoint and, when enabled, the file host.
func webMux(ws http.Handler, fh *FileHost) http.Handler {
	if fh == nil {
		return ws
	}
	mux := http.NewServeMux()
	mux.Handle("/upload", fh)
	mux.Handle("/upload/", fh)
	mux.Handle("/", ws)
	return mux
}

