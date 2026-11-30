package main

import (
	"strings"
	"testing"
)

var lrCaps = []string{"labeled-response", "batch", "message-tags", "echo-message"}

func TestLabeledResponseShapes(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", append(lrCaps, "draft/chathistory")...)
	b := register(t, s, "bob")

	// No response: ACK.
	if got := a.run("@label=a1 MODE alice +i"); !containsLine(got, "@label=a1 :alice!alice@irc.test MODE alice +i") {
		t.Errorf("one-line response: %v", got)
	}
	if got := a.run("@label=a2 PONG x"); !containsLine(got, "@label=a2 :irc.test ACK") {
		t.Errorf("ACK: %v", got)
	}

	// Echo of a PRIVMSG is the response.
	got := a.run("@label=a3 PRIVMSG bob :hi")
	if !containsLine(got, "@label=a3") || !containsLine(got, "PRIVMSG bob :hi") {
		t.Errorf("echo: %v", got)
	}
	if l := b.expect("PRIVMSG bob :hi"); strings.Contains(l, "label") {
		t.Errorf("the recipient saw the label: %q", l)
	}

	// Several lines: one labeled-response batch, every line inside it,
	// including those from the channel goroutine (NAMES after JOIN).
	got = a.run("@label=a4 JOIN #lr")
	if !containsLine(got, "@label=a4 :irc.test BATCH +") || !containsLine(got, "labeled-response") {
		t.Fatalf("no labeled batch: %v", got)
	}
	var id string
	for _, l := range got {
		if strings.Contains(l, "labeled-response") {
			f := strings.Fields(l)
			id = f[len(f)-2][1:]
		}
	}
	for _, want := range []string{" JOIN #lr", " 353 ", " 366 "} {
		found := false
		for _, l := range got {
			if strings.Contains(l, want) && strings.Contains(l, "batch="+id) {
				found = true
			}
		}
		if !found {
			t.Errorf("%q not inside the labeled batch: %v", want, got)
		}
	}
	if !containsLine(got, "BATCH -"+id) {
		t.Errorf("batch not closed: %v", got)
	}

	// A response that is already one batch carries the label itself.
	a.send("PRIVMSG #lr :history")
	a.expect("PRIVMSG #lr :history") // the echo, from the channel goroutine
	got = a.run("@label=a5 CHATHISTORY LATEST #lr * 5")
	if !containsLine(got, "@label=a5 :irc.test BATCH +") || containsLine(got, "labeled-response") {
		t.Errorf("chathistory should carry the label on its own batch: %v", got)
	}
}

func TestLabeledResponseLeavesOtherUsersOut(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", lrCaps...)
	b := register(t, s, "bob")
	a.join("#x")
	b.join("#x")
	a.sync()
	// bob's message arrives while alice's labeled WHOIS is handled; it must
	// not be taken into her response.
	b.send("PRIVMSG #x :unrelated")
	got := a.run("@label=w1 WHOIS bob")
	for _, l := range got {
		if strings.Contains(l, "unrelated") && strings.Contains(l, "batch=") {
			t.Errorf("another user's message was taken into the response: %q", l)
		}
	}
}

func TestNoLabelWithoutTheCap(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", "message-tags")
	if got := a.run("@label=z PONG x"); containsLine(got, "label") || containsLine(got, "ACK") {
		t.Errorf("label used without labeled-response: %v", got)
	}
}
