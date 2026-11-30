package main

import (
	"strings"
	"testing"
)

const redactCaps = "draft/message-redaction"

// msgidOf returns the msgid tag of a line.
func msgidOf(t *testing.T, line string) string {
	t.Helper()
	for _, tag := range strings.Split(strings.TrimPrefix(strings.SplitN(line, " ", 2)[0], "@"), ";") {
		if strings.HasPrefix(tag, "msgid=") {
			return tag[6:]
		}
	}
	t.Fatalf("no msgid in %q", line)
	return ""
}

func TestREDACTChannel(t *testing.T) {
	s := testServer(t)
	op := register(t, s, "op", redactCaps, "draft/chathistory", "message-ids")
	a := register(t, s, "alice", redactCaps, "message-ids", "echo-message")
	b := register(t, s, "bob", redactCaps)
	old := register(t, s, "carol")
	for _, c := range []*testClient{op, a, b, old} {
		c.join("#r")
	}
	op.sync()

	a.send("PRIVMSG #r :oops")
	id := msgidOf(t, a.expect("PRIVMSG #r :oops"))
	b.expect(":oops")
	old.expect(":oops")
	op.expect(":oops")

	// bob is neither sender nor op.
	b.send("REDACT #r " + id)
	b.expect("FAIL REDACT REDACT_FORBIDDEN #r " + id)

	a.send("REDACT #r " + id + " :typo")
	want := "REDACT #r " + id + " :typo"
	a.expect(want)
	b.expect(want)
	op.expect(want)
	if got := old.sync(); containsLine(got, "REDACT") {
		t.Errorf("carol without the cap got REDACT: %v", got)
	}
	if h := op.run("CHATHISTORY LATEST #r * 10"); containsLine(h, "oops") {
		t.Errorf("redacted message still in history: %v", h)
	}

	a.send("REDACT #r " + id)
	a.expect("FAIL REDACT UNKNOWN_MSGID #r " + id)

	// An op may redact anyone's message.
	b.send("PRIVMSG #r :spam")
	l := op.expect(":spam")
	op.send("REDACT #r " + msgidOf(t, l))
	b.expect("REDACT #r ")
}

func TestREDACTNeedsCapAndDM(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", redactCaps, "message-ids", "echo-message")
	b := register(t, s, "bob", redactCaps)
	plain := register(t, s, "carol")
	if got := plain.run("REDACT bob x"); !containsLine(got, " 421 ") {
		t.Errorf("REDACT without the cap: %v", got)
	}
	a.send("PRIVMSG bob :private oops")
	id := msgidOf(t, a.expect("private oops"))
	b.expect("private oops")
	b.send("REDACT alice " + id)
	b.expect("FAIL REDACT REDACT_FORBIDDEN alice " + id)
	a.send("REDACT bob " + id)
	a.expect("REDACT bob " + id)
	b.expect("REDACT bob " + id)
}
