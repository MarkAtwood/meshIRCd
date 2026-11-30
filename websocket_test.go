package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// wsClient is a minimal masked-frame WebSocket client for tests.
type wsClient struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
}

func dialWS(t *testing.T, s *Server, proto string) (*wsClient, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go (&http.Server{Handler: &wsHandler{server: s}}).Serve(ln)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	req := "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key +
		"\r\nSec-WebSocket-Version: 13\r\n"
	if proto != "" {
		req += "Sec-WebSocket-Protocol: " + proto + "\r\n"
	}
	conn.Write([]byte(req + "\r\n"))
	br := bufio.NewReader(conn)
	var head strings.Builder
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		head.WriteString(l)
		if l == "\r\n" {
			break
		}
	}
	if !strings.Contains(head.String(), "101") || !strings.Contains(head.String(), "Sec-WebSocket-Accept: "+wsAccept(key)) {
		t.Fatalf("handshake: %q", head.String())
	}
	return &wsClient{t: t, conn: conn, br: br}, head.String()
}

func (w *wsClient) sendFrame(op byte, payload []byte, fin bool) {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	hdr := []byte{b0}
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 0xffff:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	mask := make([]byte, 4)
	rand.Read(mask)
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	w.conn.Write(append(append(hdr, mask...), masked...))
}

func (w *wsClient) send(line string) { w.sendFrame(wsOpText, []byte(line), true) }

// recv reads one server frame.
func (w *wsClient) recv() (op byte, payload string) {
	w.t.Helper()
	w.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var h [2]byte
	if _, err := io.ReadFull(w.br, h[:]); err != nil {
		w.t.Fatalf("recv: %v", err)
	}
	if h[1]&0x80 != 0 {
		w.t.Fatal("server frames must not be masked")
	}
	n := int(h[1] & 0x7f)
	if n == 126 {
		var b [2]byte
		io.ReadFull(w.br, b[:])
		n = int(binary.BigEndian.Uint16(b[:]))
	}
	buf := make([]byte, n)
	io.ReadFull(w.br, buf)
	return h[0] & 0x0f, string(buf)
}

func (w *wsClient) expect(want string) string {
	w.t.Helper()
	for {
		op, p := w.recv()
		if op == wsOpText || op == wsOpBinary {
			if strings.Contains(p, "\r") || strings.Contains(p, "\n") {
				w.t.Fatalf("a message carries a line ending: %q", p)
			}
			if strings.Contains(p, want) {
				return p
			}
		}
	}
}

func TestWebSocketIRC(t *testing.T) {
	s := testServer(t)
	bob := register(t, s, "bob")
	w, head := dialWS(t, s, "text.ircv3.net, binary.ircv3.net")
	if !strings.Contains(head, "Sec-WebSocket-Protocol: text.ircv3.net") {
		t.Errorf("subprotocol: %q", head)
	}
	w.send("NICK webby")
	w.send("USER w 0 * :Web")
	w.expect(" 001 webby ")
	// A fragmented message, and a ping between its fragments.
	w.sendFrame(wsOpText, []byte("PRIVMSG bob :from "), false)
	w.sendFrame(wsOpPing, []byte("p"), true)
	for {
		op, p := w.recv() // the rest of the welcome burst comes first
		if op == wsOpPong {
			if p != "p" {
				t.Errorf("pong payload %q", p)
			}
			break
		}
	}
	w.sendFrame(wsOpContinuation, []byte("the web"), true)
	bob.expect(":webby!w@irc.test PRIVMSG bob :from the web")
	bob.send("PRIVMSG webby :hello back")
	w.expect("PRIVMSG webby :hello back")
}

func TestWebSocketBinaryAndLimits(t *testing.T) {
	s := testServer(t)
	w, _ := dialWS(t, s, "binary.ircv3.net")
	w.sendFrame(wsOpBinary, []byte("NICK bin"), true)
	w.sendFrame(wsOpBinary, []byte("USER b 0 * :b"), true)
	for {
		op, p := w.recv()
		if strings.Contains(p, " 001 ") {
			if op != wsOpBinary {
				t.Errorf("binary.ircv3.net answered with opcode %d", op)
			}
			break
		}
	}
	// An unmasked frame is a protocol error: the server closes.
	w.conn.Write([]byte{0x81, 0x04, 'P', 'I', 'N', 'G'})
	for {
		op, _ := w.recv()
		if op == wsOpClose {
			return
		}
	}
}
