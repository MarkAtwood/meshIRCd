package main

import (
	"fmt"
	"strings"
	"testing"
)

var mlCaps = []string{"draft/multiline", "batch", "message-tags", "message-ids", "echo-message"}

func sendMultiline(c *testClient, target string, lines ...string) {
	c.send("@+draft/reply=abc BATCH +m1 draft/multiline " + target)
	for _, l := range lines {
		if strings.HasPrefix(l, "+") { // concatenate with the next line
			c.send("@batch=m1;draft/multiline-concat PRIVMSG " + target + " :" + l[1:])
		} else {
			c.send("@batch=m1 PRIVMSG " + target + " :" + l)
		}
	}
	c.send("BATCH -m1")
}

func TestMultilineToCapableAndFallbackClients(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", mlCaps...)
	b := register(t, s, "bob", mlCaps...)
	old := register(t, s, "carol", "message-tags", "message-ids")
	for _, c := range []*testClient{a, b, old} {
		c.join("#m")
	}
	if ls := a.capLS(); !strings.Contains(ls, "draft/multiline=max-bytes=4096,max-lines=100") {
		t.Errorf("LS: %s", ls)
	}

	sendMultiline(a, "#m", "first line", "", "+second ", "line")
	got := b.until("BATCH -")
	if !containsLine(got, "BATCH +") || !containsLine(got, "draft/multiline #m") || !containsLine(got, "+draft/reply=abc") {
		t.Errorf("bob's batch opening: %v", got)
	}
	if count(got, "PRIVMSG #m") != 4 || !containsLine(got, "draft/multiline-concat") {
		t.Errorf("bob's lines: %v", got)
	}
	a.expect("BATCH -") // the echo

	got = old.until("PRIVMSG #m :line")
	if count(got, "PRIVMSG #m") != 3 {
		t.Errorf("fallback must drop the blank line and keep the rest: %v", got)
	}
	if containsLine(got, "BATCH") {
		t.Errorf("fallback client got a batch: %v", got)
	}
	ids := 0
	for _, l := range got {
		if strings.Contains(l, "msgid=") {
			ids++
		}
	}
	if ids != 1 {
		t.Errorf("msgid must be on the first fallback line only: %v", got)
	}
}

func TestMultilineErrors(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", mlCaps...)
	register(t, s, "bob")

	a.send("BATCH +x draft/multiline bob")
	a.send("@batch=x PRIVMSG carol :wrong target")
	a.expect("FAIL BATCH MULTILINE_INVALID_TARGET bob carol")
	a.send("BATCH -x")

	a.send("BATCH +y draft/multiline bob")
	for i := 0; i <= multilineMaxLines; i++ {
		a.send(fmt.Sprintf("@batch=y PRIVMSG bob :%d", i))
	}
	a.expect("FAIL BATCH MULTILINE_MAX_LINES 100")
	a.send("BATCH -y")

	a.send("BATCH +z draft/multiline bob")
	for i := 0; i < 12; i++ {
		a.send("@batch=z PRIVMSG bob :" + strings.Repeat("w", 400))
	}
	a.expect("FAIL BATCH MULTILINE_MAX_BYTES 4096")
	a.send("BATCH -z")

	a.send("BATCH +q something/else bob")
	a.expect("FAIL BATCH UNKNOWN_TYPE q something/else")
	a.send("BATCH -q")

	a.send("BATCH +w draft/multiline bob")
	a.send("@batch=w;draft/multiline-concat PRIVMSG bob :")
	a.expect("FAIL BATCH MULTILINE_INVALID")
	a.send("BATCH -w")

	if got := a.run("BATCH -never"); !containsLine(got, "FAIL BATCH MULTILINE_INVALID never") {
		t.Errorf("closing an unopened batch: %v", got)
	}
}

func TestMultilineInHistory(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", append(mlCaps, "draft/chathistory")...)
	old := register(t, s, "carol", "draft/chathistory", "batch")
	a.join("#h")
	old.join("#h")
	sendMultiline(a, "#h", "one", "two")
	a.expect("BATCH -")
	old.expect(":two")

	got := a.run("CHATHISTORY LATEST #h * 10")
	if !containsLine(got, "draft/multiline #h") || count(got, "PRIVMSG #h") != 2 {
		t.Errorf("history to a multiline client: %v", got)
	}
	got = old.run("CHATHISTORY LATEST #h * 10")
	n := 0
	for _, l := range got {
		if strings.Contains(l, "PRIVMSG #h") && strings.Contains(l, "batch=") {
			n++
		}
	}
	if n != 2 || containsLine(got, "draft/multiline") {
		t.Errorf("history fallback lines must stay in the chathistory batch: %v", got)
	}
}
