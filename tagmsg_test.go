package main

import (
	"strings"
	"testing"
)

func TestTAGMSGReachesOnlyMessageTagsClients(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", "message-tags", "echo-message")
	b := register(t, s, "bob", "message-tags")
	old := register(t, s, "carol")
	for _, c := range []*testClient{a, b, old} {
		c.join("#t")
	}
	a.sync()
	b.sync()
	old.sync()

	a.send("@+draft/react=👍;+draft/reply=abc;msgid=forged TAGMSG #t")
	got := b.expect("TAGMSG #t")
	if !strings.Contains(got, "+draft/react=👍") || !strings.Contains(got, "+draft/reply=abc") {
		t.Errorf("bob lacks client tags: %q", got)
	}
	if strings.Contains(got, "forged") {
		t.Errorf("a client-set server tag was relayed: %q", got)
	}
	a.expect("TAGMSG #t") // echo
	if l := old.sync(); containsLine(l, "TAGMSG") {
		t.Errorf("carol, without message-tags, got TAGMSG: %v", l)
	}

	// A PRIVMSG carries client tags too, but only to those who asked.
	a.send("@+draft/reply=xyz PRIVMSG #t :hi")
	if got := b.expect("PRIVMSG #t"); !strings.Contains(got, "+draft/reply=xyz") {
		t.Errorf("bob: %q", got)
	}
	if got := old.expect("PRIVMSG #t"); strings.HasPrefix(got, "@") {
		t.Errorf("carol got tags: %q", got)
	}

	// TAGMSG to a nick.
	a.send("@+typing=active TAGMSG bob")
	if got := b.expect("TAGMSG bob"); !strings.Contains(got, "+typing=active") {
		t.Errorf("bob DM: %q", got)
	}
}

func TestRefusedChannelMessageIsNeitherEchoedNorKept(t *testing.T) {
	s := testServer(t)
	op := register(t, s, "op", "draft/chathistory")
	out := register(t, s, "out", "echo-message")
	op.join("#m")
	op.run("MODE #m +n")
	out.send("PRIVMSG #m :should not land")
	// The 404 comes from the channel goroutine, so it is waited for.
	if got := append(out.until(" 404 "), out.sync()...); containsLine(got, "should not land") {
		t.Errorf("refused message echoed: %v", got)
	}
	if h := op.run("CHATHISTORY LATEST #m * 10"); containsLine(h, "should not land") {
		t.Errorf("refused message kept in history: %v", h)
	}
}

func TestClientOnlyTags(t *testing.T) {
	got := clientOnlyTags(map[string]string{"+a": "1", "+vendor.example/b": "2", "c": "3", "+": "x", "+bad key": "y", "+/x": "z"})
	if len(got) != 2 || got["+a"] != "1" || got["+vendor.example/b"] != "2" {
		t.Errorf("got %v", got)
	}
}
