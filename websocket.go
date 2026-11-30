package main

// IRC over WebSocket (ircv3-websocket), with the RFC 6455 server side
// written here rather than taken as a dependency. Each WebSocket message is
// one IRC line without its CRLF. The subprotocols are text.ircv3.net (text
// frames) and binary.ircv3.net (binary frames); a client that offers
// neither gets text.

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxMessage = maxClientTagsLen + maxLineLen // one line, tags included

	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA
)

// wsConn is a WebSocket connection seen as a net.Conn of CRLF-ended lines.
type wsConn struct {
	net.Conn
	br       *bufio.Reader
	binary   bool
	pending  []byte // the rest of the last message, with its CRLF, for Read
	wmu      sync.Mutex
	wbuf     []byte // written bytes not yet ending a line
	closeErr error
}

func (w *wsConn) Read(p []byte) (int, error) {
	for len(w.pending) == 0 {
		msg, err := w.readMessage()
		if err != nil {
			return 0, err
		}
		w.pending = append(msg, '\r', '\n')
	}
	n := copy(p, w.pending)
	w.pending = w.pending[n:]
	return n, nil
}

var errWSClosed = errors.New("websocket closed")

// readMessage returns the next whole data message, answering pings and
// close frames on the way.
func (w *wsConn) readMessage() ([]byte, error) {
	var msg []byte
	started := false
	for {
		fin, op, payload, err := w.readFrame()
		if err != nil {
			return nil, err
		}
		switch op {
		case wsOpPing:
			if err := w.writeFrame(wsOpPong, payload); err != nil {
				return nil, err
			}
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			code := []byte{0x03, 0xe8} // 1000, normal closure
			if len(payload) >= 2 {
				code = payload[:2]
			}
			_ = w.writeFrame(wsOpClose, code)
			return nil, errWSClosed
		case wsOpText, wsOpBinary:
			if started {
				w.fail(1002)
				return nil, errors.New("websocket: new message inside a fragmented one")
			}
			started = true
		case wsOpContinuation:
			if !started {
				w.fail(1002)
				return nil, errors.New("websocket: continuation without a message")
			}
		default:
			w.fail(1002)
			return nil, fmt.Errorf("websocket: unknown opcode %d", op)
		}
		if len(msg)+len(payload) > wsMaxMessage {
			w.fail(1009)
			return nil, errors.New("websocket: message too big")
		}
		msg = append(msg, payload...)
		if fin {
			// A line cannot hold a CR or LF; one would split it.
			if i := strings.IndexAny(string(msg), "\r\n"); i >= 0 {
				msg = msg[:i]
			}
			return msg, nil
		}
	}
}

func (w *wsConn) readFrame() (fin bool, op byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(w.br, h[:]); err != nil {
		return
	}
	fin, op = h[0]&0x80 != 0, h[0]&0x0f
	if h[0]&0x70 != 0 {
		w.fail(1002)
		return false, 0, nil, errors.New("websocket: reserved bits set")
	}
	if h[1]&0x80 == 0 {
		w.fail(1002) // RFC 6455 5.1: a client's frames are masked
		return false, 0, nil, errors.New("websocket: unmasked client frame")
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(w.br, b[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(w.br, b[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if op >= wsOpClose && (n > 125 || !fin) {
		w.fail(1002)
		return false, 0, nil, errors.New("websocket: bad control frame")
	}
	if n > wsMaxMessage {
		w.fail(1009)
		return false, 0, nil, errors.New("websocket: frame too big")
	}
	var mask [4]byte
	if _, err = io.ReadFull(w.br, mask[:]); err != nil {
		return
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(w.br, payload); err != nil {
		return
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return fin, op, payload, nil
}

func (w *wsConn) writeFrame(op byte, payload []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	return w.writeFrameLocked(op, payload)
}

func (w *wsConn) writeFrameLocked(op byte, payload []byte) error {
	hdr := []byte{0x80 | op}
	switch n := len(payload); {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 0xffff:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	if _, err := w.Conn.Write(append(hdr, payload...)); err != nil {
		return err
	}
	return nil
}

// fail sends a close frame with code and gives up on the connection.
func (w *wsConn) fail(code uint16) {
	_ = w.writeFrame(wsOpClose, []byte{byte(code >> 8), byte(code)})
}

// Write takes CRLF-ended lines and sends each as one message.
func (w *wsConn) Write(p []byte) (int, error) {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	w.wbuf = append(w.wbuf, p...)
	op := byte(wsOpText)
	if w.binary {
		op = wsOpBinary
	}
	for {
		i := strings.Index(string(w.wbuf), "\n")
		if i < 0 {
			break
		}
		line := strings.TrimRight(string(w.wbuf[:i]), "\r")
		w.wbuf = w.wbuf[i+1:]
		if err := w.writeFrameLocked(op, []byte(line)); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// wsAccept is the Sec-WebSocket-Accept value for key.
func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsHandler upgrades requests to IRC connections on s.
type wsHandler struct {
	server  *Server
	origins []string // allowed Origin values; empty allows any
}

func (h *wsHandler) originAllowed(origin string) bool {
	if len(h.origins) == 0 || origin == "" {
		return true
	}
	for _, o := range h.origins {
		if strings.EqualFold(o, origin) {
			return true
		}
	}
	return false
}

func (h *wsHandler) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		http.Error(rw, "this endpoint speaks IRC over WebSocket", http.StatusBadRequest)
		return
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		rw.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(rw, "unsupported WebSocket version", http.StatusUpgradeRequired)
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if raw, err := base64.StdEncoding.DecodeString(key); err != nil || len(raw) != 16 {
		http.Error(rw, "bad Sec-WebSocket-Key", http.StatusBadRequest)
		return
	}
	if !h.originAllowed(r.Header.Get("Origin")) {
		http.Error(rw, "origin not allowed", http.StatusForbidden)
		return
	}
	proto := ""
	for _, p := range strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",") {
		p = strings.TrimSpace(p)
		if p == "binary.ircv3.net" || p == "text.ircv3.net" {
			proto = p
			break
		}
	}
	hj, ok := rw.(http.Hijacker)
	if !ok {
		http.Error(rw, "cannot take over the connection", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		log.Printf("websocket: hijack: %v", err)
		return
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAccept(key) + "\r\n"
	if proto != "" {
		resp += "Sec-WebSocket-Protocol: " + proto + "\r\n"
	}
	if _, err := conn.Write([]byte(resp + "\r\n")); err != nil {
		conn.Close()
		return
	}
	ws := &wsConn{Conn: conn, br: brw.Reader, binary: proto == "binary.ircv3.net"}
	client := newClient(ws, h.server)
	go client.writeLoop()
	go client.readLoop()
}

// serveWebSocket listens for IRC over WebSocket on l (already TLS).
func serveWebSocket(l net.Listener, s *Server, origins []string) {
	srv := &http.Server{
		Handler:           webMux(&wsHandler{server: s, origins: origins}, s.filehost),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("websocket: %v", err)
	}
}
