package main

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

// testServer returns a server with flood control effectively off, so a test
// can send as fast as it likes.
func testServer(t *testing.T) *Server {
	t.Helper()
	s := newServer("irc.test", "TestNet", "", "operpass")
	s.floodRate = 1e6
	s.floodBurst = 1e6
	s.challengeEvery = 0
	return s
}

// testClient is one raw-line connection to a testServer over net.Pipe.
type testClient struct {
	t     *testing.T
	conn  net.Conn
	lines chan string
	nick  string
}

// connect attaches a client to s the way the listener does, without
// registering it.
func connect(t *testing.T, s *Server) *testClient {
	t.Helper()
	serverSide, clientSide := net.Pipe()
	c := newClient(serverSide, s)
	go c.writeLoop()
	go c.readLoop()

	tc := &testClient{t: t, conn: clientSide, lines: make(chan string, 1024)}
	go func() {
		sc := bufio.NewScanner(clientSide)
		for sc.Scan() {
			tc.lines <- sc.Text()
		}
		close(tc.lines)
	}()
	t.Cleanup(func() { clientSide.Close() })
	return tc
}

// connectTCP attaches a client over a real loopback TCP connection, for
// tests that need addresses (the DCC relay).
func connectTCP(t *testing.T, s *Server) *testClient {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	clientSide, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	serverSide := <-accepted
	c := newClient(serverSide, s)
	go c.writeLoop()
	go c.readLoop()
	tc := &testClient{t: t, conn: clientSide, lines: make(chan string, 1024)}
	go func() {
		sc := bufio.NewScanner(clientSide)
		for sc.Scan() {
			tc.lines <- sc.Text()
		}
		close(tc.lines)
	}()
	t.Cleanup(func() { clientSide.Close() })
	return tc
}

// registerTCP is register over connectTCP.
func registerTCP(t *testing.T, s *Server, nick string) *testClient {
	t.Helper()
	tc := connectTCP(t, s)
	tc.nick = nick
	tc.send("NICK " + nick)
	tc.send("USER " + nick + " 0 * :Real " + nick)
	tc.expect(" 366 " + nick + " ## ")
	tc.sync()
	return tc
}

// register connects and registers nick, negotiating caps first when any are
// given, and waits for the end of the welcome burst.
func register(t *testing.T, s *Server, nick string, caps ...string) *testClient {
	t.Helper()
	tc := connect(t, s)
	tc.nick = nick
	if len(caps) > 0 {
		tc.send("CAP LS 302")
		tc.send("CAP REQ :" + strings.Join(caps, " "))
		tc.expect(" ACK ")
	}
	tc.send("NICK " + nick)
	tc.send("USER " + nick + " 0 * :Real " + nick)
	if len(caps) > 0 {
		tc.send("CAP END")
	}
	tc.expect(" 001 ")
	// Registration ends by auto-joining "##", which the channel goroutine
	// answers asynchronously; wait for its end of NAMES.
	tc.expect(" 366 " + nick + " ## ")
	tc.sync()
	return tc
}

func (tc *testClient) send(line string) {
	tc.t.Helper()
	_ = tc.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := tc.conn.Write([]byte(line + "\r\n")); err != nil {
		tc.t.Fatalf("%s: write %q: %v", tc.nick, line, err)
	}
}

// expect reads lines until one contains want, and returns it. Lines before it
// are discarded.
func (tc *testClient) expect(want string) string {
	tc.t.Helper()
	got := tc.until(want)
	return got[len(got)-1]
}

// until reads lines until one contains want, and returns every line read,
// the match last.
func (tc *testClient) until(want string) []string {
	tc.t.Helper()
	deadline := time.After(2 * time.Second)
	var seen []string
	for {
		select {
		case l, ok := <-tc.lines:
			if !ok {
				tc.t.Fatalf("%s: connection closed waiting for %q; saw:\n%s", tc.nick, want, strings.Join(seen, "\n"))
			}
			seen = append(seen, l)
			if strings.Contains(l, want) {
				return seen
			}
		case <-deadline:
			tc.t.Fatalf("%s: timed out waiting for %q; saw:\n%s", tc.nick, want, strings.Join(seen, "\n"))
		}
	}
}

// sync sends a PING and returns every line received before its PONG, so a
// test can assert on exactly what a command produced.
func (tc *testClient) sync() []string {
	tc.t.Helper()
	token := "sync" + time.Now().Format("150405.000000000")
	tc.send("PING " + token)
	var got []string
	deadline := time.After(2 * time.Second)
	for {
		select {
		case l, ok := <-tc.lines:
			if !ok {
				tc.t.Fatalf("%s: connection closed during sync; saw:\n%s", tc.nick, strings.Join(got, "\n"))
			}
			if strings.Contains(l, "PONG") && strings.Contains(l, token) {
				return got
			}
			got = append(got, l)
		case <-deadline:
			tc.t.Fatalf("%s: timed out in sync; saw:\n%s", tc.nick, strings.Join(got, "\n"))
		}
	}
}

// run sends line and returns what it produced, up to a sync.
func (tc *testClient) run(line string) []string {
	tc.t.Helper()
	tc.send(line)
	return tc.sync()
}

func containsLine(lines []string, want string) bool {
	for _, l := range lines {
		if strings.Contains(l, want) {
			return true
		}
	}
	return false
}

func TestHarnessRegistersAndMessages(t *testing.T) {
	s := testServer(t)
	alice := register(t, s, "alice")
	bob := register(t, s, "bob")

	alice.join("#room")
	bob.join("#room")
	alice.expect("JOIN #room") // bob's join, seen by alice
	alice.sync()

	bob.run("PRIVMSG #room :hello")
	got := alice.expect("PRIVMSG #room")
	if !strings.HasSuffix(got, ":hello") || !strings.Contains(got, ":bob!") {
		t.Fatalf("alice got %q", got)
	}
}

// join joins ch and waits for the end of its NAMES, which the channel
// goroutine sends asynchronously.
func (tc *testClient) join(ch string) {
	tc.t.Helper()
	tc.send("JOIN " + ch)
	tc.expect(" 366 " + tc.nick + " " + ch + " ")
	tc.sync()
}

// addAccount registers a password account.
func addAccount(s *Server, name, password string) {
	a := &Account{Name: name}
	a.setPassword(password)
	s.ircv3.accounts.Register(a)
}

// capLS sends CAP LS 302 and returns every capability offered, across the
// continuation lines, space-separated.
func (tc *testClient) capLS() string {
	tc.t.Helper()
	tc.send("CAP LS 302")
	var all []string
	for {
		l := tc.expect(" LS ")
		all = append(all, l[strings.LastIndex(l, " :")+2:])
		if !strings.Contains(l, " LS * :") {
			return " " + strings.Join(all, " ") + " "
		}
	}
}

