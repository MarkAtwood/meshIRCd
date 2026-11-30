package main

import (
	"strings"
	"testing"
)

func TestCapLS302CarriesValuesAndOnlyHonouredCaps(t *testing.T) {
	s := testServer(t)
	c := connect(t, s)
	c.send("CAP LS 302")
	ls := c.expect(" CAP * LS ")
	if !strings.Contains(ls, "sasl=EXTERNAL,PLAIN") {
		t.Errorf("302 LS lacks sasl value: %q", ls)
	}
	for _, withdrawn := range []string{"labeled-response", "chghost", " metadata"} {
		if strings.Contains(ls, withdrawn) {
			t.Errorf("LS offers %q, which nothing honours: %q", withdrawn, ls)
		}
	}

	c2 := connect(t, s)
	c2.send("CAP LS")
	ls = c2.expect(" CAP * LS ")
	if strings.Contains(ls, "sasl=") {
		t.Errorf("pre-302 LS carries a value: %q", ls)
	}
}

func TestCapREQIsAtomic(t *testing.T) {
	s := testServer(t)
	c := connect(t, s)
	c.send("CAP REQ :server-time no-such-cap")
	if l := c.expect(" CAP "); !strings.Contains(l, " NAK :server-time no-such-cap") {
		t.Fatalf("want whole request NAKed, got %q", l)
	}
	c.send("CAP LIST")
	if l := c.expect(" CAP "); strings.Contains(l, "server-time") {
		t.Fatalf("NAKed request partly applied: %q", l)
	}
	c.send("CAP REQ :server-time batch")
	c.expect(" ACK :server-time batch")
	c.send("CAP REQ :-batch")
	c.expect(" ACK :-batch")
	c.send("CAP LIST")
	if l := c.expect(" LIST "); !strings.Contains(l, "server-time") || strings.Contains(l, "batch") {
		t.Fatalf("LIST after -batch: %q", l)
	}
}

func TestChathistoryBatchOnlyWhenNegotiated(t *testing.T) {
	s := testServer(t)
	alice := register(t, s, "alice", "draft/chathistory", "batch")
	bob := register(t, s, "bob", "draft/chathistory")
	alice.join("#h")
	bob.join("#h")
	alice.run("PRIVMSG #h :one")
	bob.sync()

	got := alice.run("CHATHISTORY LATEST #h * 10")
	if !containsLine(got, "BATCH +") || !containsLine(got, "BATCH -") {
		t.Errorf("batch client got no batch:\n%s", strings.Join(got, "\n"))
	}
	got = bob.run("CHATHISTORY LATEST #h * 10")
	if containsLine(got, "BATCH") || containsLine(got, "batch=") {
		t.Errorf("non-batch client got a batch:\n%s", strings.Join(got, "\n"))
	}
	if !containsLine(got, ":one") {
		t.Errorf("non-batch client got no history:\n%s", strings.Join(got, "\n"))
	}
}

// A CAP REQ after registration while channel traffic flows exercises the
// lock on caps; run with -race.
func TestCapREQAfterRegistrationIsRaceFree(t *testing.T) {
	s := testServer(t)
	alice := register(t, s, "alice")
	bob := register(t, s, "bob")
	alice.join("#r")
	bob.join("#r")
	for i := 0; i < 20; i++ {
		alice.send("PRIVMSG #r :x")
		bob.send("CAP REQ :server-time")
		bob.send("CAP REQ :-server-time")
	}
	alice.sync()
	bob.sync()
}
