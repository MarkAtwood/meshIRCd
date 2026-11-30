package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCtcpDCCParse(t *testing.T) {
	args, ok := ctcpDCC("\x01DCC SEND \"my file.txt\" 16909060 5000 1234\x01")
	if !ok || len(args) != 5 || args[1] != `"my file.txt"` || args[2] != "16909060" {
		t.Fatalf("got %q %v", args, ok)
	}
	if _, ok := ctcpDCC("\x01ACTION waves\x01"); ok {
		t.Error("ACTION parsed as DCC")
	}
	if _, ok := ctcpDCC("DCC SEND x 1 2"); ok {
		t.Error("text without CTCP framing parsed as DCC")
	}
	if got := dccIP(net.ParseIP("1.2.3.4")); got != "16909060" {
		t.Errorf("dccIP = %s", got)
	}
}

// dccOfferFields returns the address and port of a delivered DCC SEND.
func dccOfferFields(t *testing.T, line string) (ip, port string) {
	t.Helper()
	i := strings.Index(line, "\x01DCC ")
	if i < 0 {
		t.Fatalf("no DCC in %q", line)
	}
	args, _ := ctcpDCC(line[i:])
	return args[2], args[3]
}

func TestDCCSendGoesThroughTheRelay(t *testing.T) {
	s := testServer(t)
	s.dcc.allowLoopback = true
	alice := registerTCP(t, s, "alice")
	bob := registerTCP(t, s, "bob")

	// alice's client listens for the transfer.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	alicePort := ln.Addr().(*net.TCPAddr).Port

	// The address in the message is a lie; the relay must not use it.
	alice.send(fmt.Sprintf("PRIVMSG bob :\x01DCC SEND \"a b.txt\" %s %d 5\x01", dccIP(net.ParseIP("203.0.113.9")), alicePort))
	line := bob.expect("DCC SEND")
	ip, port := dccOfferFields(t, line)
	if ip != dccIP(net.ParseIP("127.0.0.1")) || port == strconv.Itoa(alicePort) {
		t.Fatalf("offer not rewritten to the relay: %q", line)
	}
	if strings.Contains(line, dccIP(net.ParseIP("203.0.113.9"))) {
		t.Fatalf("offer still carries the sender's address: %q", line)
	}

	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Write([]byte("hello"))
		r := bufio.NewReader(conn)
		ack, _ := r.ReadString('!')
		got <- ack
	}()

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 5)
	if _, err := conn.Read(buf); err != nil || string(buf) != "hello" {
		t.Fatalf("receiver read %q, %v", buf, err)
	}
	conn.Write([]byte("ack!"))
	select {
	case a := <-got:
		if a != "ack!" {
			t.Fatalf("offerer read %q", a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("offerer never got the ack")
	}
}

func TestDCCResumeAndAcceptTranslatePorts(t *testing.T) {
	s := testServer(t)
	s.dcc.allowLoopback = true
	alice := registerTCP(t, s, "alice")
	bob := registerTCP(t, s, "bob")
	alice.send("PRIVMSG bob :\x01DCC SEND f.txt 1 40000 100\x01")
	_, relayPort := dccOfferFields(t, bob.expect("DCC SEND"))

	bob.send("PRIVMSG alice :\x01DCC RESUME f.txt " + relayPort + " 50\x01")
	if l := alice.expect("DCC RESUME"); !strings.Contains(l, "RESUME f.txt 40000 50") {
		t.Errorf("RESUME not mapped to the offerer's port: %q", l)
	}
	alice.send("PRIVMSG bob :\x01DCC ACCEPT f.txt 40000 50\x01")
	if l := bob.expect("DCC ACCEPT"); !strings.Contains(l, "ACCEPT f.txt "+relayPort+" 50") {
		t.Errorf("ACCEPT not mapped to the relay port: %q", l)
	}
}

func TestDCCRefusals(t *testing.T) {
	s := testServer(t)
	alice := register(t, s, "alice") // net.Pipe: no address the relay could dial
	bob := register(t, s, "bob")
	alice.join("#c")
	bob.join("#c")

	cases := []struct{ line, why string }{
		{"PRIVMSG #c :\x01DCC SEND f 1 4000\x01", "not a channel"},
		{"PRIVMSG bob :\x01DCC SEND f 1 4000\x01", "no relay address"},
		{"PRIVMSG bob :\x01DCC XMIT f 1 4000\x01", "DCC XMIT is not relayed"},
		{"PRIVMSG bob :\x01DCC RESUME f 4000 1\x01", "no relayed offer"},
	}
	for _, c := range cases {
		if got := alice.run(c.line); !containsLine(got, c.why) {
			t.Errorf("%q: want a NOTICE saying %q, got %v", c.line, c.why, got)
		}
	}
	if got := bob.sync(); containsLine(got, "DCC") {
		t.Errorf("a refused DCC was delivered: %v", got)
	}

	// Ordinary CTCP passes untouched.
	alice.send("PRIVMSG bob :\x01VERSION\x01")
	bob.expect("\x01VERSION\x01")

	s.dcc.mode = dccModeRefuse
	if got := alice.run("PRIVMSG bob :\x01DCC SEND f 1 4000\x01"); !containsLine(got, "does not carry DCC") {
		t.Errorf("refuse mode: %v", got)
	}
	s.dcc.mode = dccModePassthrough
	alice.send("PRIVMSG bob :\x01DCC SEND f 1 4000\x01")
	bob.expect("\x01DCC SEND f 1 4000\x01")
}

func TestDCCNeverDialsLoopbackByDefault(t *testing.T) {
	s := testServer(t) // allowLoopback is off
	alice := registerTCP(t, s, "alice")
	registerTCP(t, s, "bob")
	if got := alice.run("PRIVMSG bob :\x01DCC SEND f 1 9051\x01"); !containsLine(got, "cannot reach your client") {
		t.Errorf("relay would dial the server's own loopback: %v", got)
	}
}

func TestNewDCCRelayConfig(t *testing.T) {
	for _, bad := range [][2]string{{"bogus", ""}, {"relay", "9-1"}, {"relay", "x"}} {
		if _, err := newDCCRelay(bad[0], "", bad[1]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	r, err := newDCCRelay("relay", "", "50000-50010")
	if err != nil || r.portMin != 50000 || r.portMax != 50010 {
		t.Errorf("%v %v", r, err)
	}
}

// dccArgs returns the DCC arguments of a delivered CTCP DCC line.
func dccArgs(t *testing.T, line string) []string {
	t.Helper()
	i := strings.Index(line, "\x01DCC ")
	if i < 0 {
		t.Fatalf("no DCC in %q", line)
	}
	args, _ := ctcpDCC(line[i:])
	return args
}

// A passive (reverse) offer names port 0 and a token. The relay replaces
// only its address; the receiver answers with its own offer and the same
// token, and that answer is relayed: the offerer connects to the relay and
// the relay dials the receiver.
func TestDCCPassiveOfferGoesThroughTheRelay(t *testing.T) {
	s := testServer(t)
	s.dcc.allowLoopback = true
	alice := registerTCP(t, s, "alice")
	bob := registerTCP(t, s, "bob")
	lie := dccIP(net.ParseIP("203.0.113.9"))

	alice.send("PRIVMSG bob :\x01DCC SEND f.txt " + lie + " 0 5 77\x01")
	offer := dccArgs(t, bob.expect("DCC SEND"))
	if len(offer) != 6 || offer[3] != "0" || offer[5] != "77" {
		t.Fatalf("passive offer not kept passive with its token: %q", offer)
	}
	if offer[2] == lie {
		t.Fatalf("passive offer still carries the sender's address: %q", offer)
	}

	// bob's client listens and answers with the same token.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	bobPort := ln.Addr().(*net.TCPAddr).Port
	bob.send(fmt.Sprintf("PRIVMSG alice :\x01DCC SEND f.txt %s %d 5 77\x01", lie, bobPort))
	answer := dccArgs(t, alice.expect("DCC SEND"))
	if len(answer) != 6 || answer[5] != "77" {
		t.Fatalf("answer lost its token: %q", answer)
	}
	if answer[2] == lie || answer[3] == strconv.Itoa(bobPort) {
		t.Fatalf("answer not rewritten to the relay: %q", answer)
	}

	// In a passive transfer the offerer connects and sends the file.
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(conn, buf); err == nil {
			got <- string(buf)
		}
	}()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+answer[3], 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("hello"))
	select {
	case b := <-got:
		if b != "hello" {
			t.Fatalf("receiver read %q", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("receiver never got the file")
	}

	// A passive RESUME names port 0 and is matched by token, so it passes.
	bob.send("PRIVMSG alice :\x01DCC RESUME f.txt 0 3 77\x01")
	if l := alice.expect("DCC RESUME"); !strings.Contains(l, "RESUME f.txt 0 3 77") {
		t.Errorf("passive RESUME altered: %q", l)
	}
}

// An XDCC batch is several SEND offers from one bot at once. Each gets its
// own relay port, up to the per-client cap; past it the bot is told why.
func TestDCCBatchOfOffers(t *testing.T) {
	s := testServer(t)
	s.dcc.allowLoopback = true
	bot := registerTCP(t, s, "bot")
	bob := registerTCP(t, s, "bob")
	ports := map[string]bool{}
	for i := 0; i < dccMaxPerClient; i++ {
		bot.send(fmt.Sprintf("PRIVMSG bob :\x01DCC SEND pack%d.bin 1 %d 100\x01", i, 40000+i))
		args := dccArgs(t, bob.expect(fmt.Sprintf("pack%d.bin", i)))
		if ports[args[3]] {
			t.Fatalf("relay port %s reused", args[3])
		}
		ports[args[3]] = true
	}
	bot.send("PRIVMSG bob :\x01DCC SEND extra.bin 1 41000 100\x01")
	bot.expect("too many DCC offers")
}
