package main

import (
	"strings"
	"testing"
)

func TestWHOMaskAndInvisibility(t *testing.T) {
	s := testServer(t)
	q := register(t, s, "querier")
	register(t, s, "alice1")
	register(t, s, "alice2")
	hidden := register(t, s, "alice3")
	hidden.run("MODE alice3 +i")
	hidden.run("PART ##") // shares nothing with querier now
	q.expect("PART ##")
	q.sync()

	got := q.run("WHO alice*")
	if count(got, " 352 ") != 2 || containsLine(got, "alice3") {
		t.Errorf("mask: want alice1 and alice2 only: %v", got)
	}
	if !containsLine(got, " 315 querier alice* :") {
		t.Errorf("end: %v", got)
	}
	// An exact nick is answered even for +i.
	if got := q.run("WHO alice3"); count(got, " 352 ") != 1 {
		t.Errorf("exact nick: %v", got)
	}
	// Sharing a channel reveals them.
	hidden.join("#meet")
	q.join("#meet")
	if got := q.run("WHO alice*"); count(got, " 352 ") != 3 {
		t.Errorf("shared channel: %v", got)
	}
	// Realname matches too.
	if got := q.run("WHO Real*alice2"); count(got, " 352 ") != 1 {
		t.Errorf("realname: %v", got)
	}
}

func TestWHOChannelVisibility(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	inv := register(t, s, "ghost")
	out := register(t, s, "outsider")
	a.join("#s")
	inv.join("#s")
	inv.run("MODE ghost +i")
	if got := out.run("WHO #s"); !containsLine(got, " alice ") || containsLine(got, " ghost ") {
		t.Errorf("non-member sees invisible member: %v", got)
	}
	a.run("MODE #s +s")
	if got := out.run("WHO #s"); count(got, " 352 ") != 0 {
		t.Errorf("secret channel listed to a non-member: %v", got)
	}
	if got := a.run("WHO #s"); count(got, " 352 ") != 2 {
		t.Errorf("member: %v", got)
	}
}

func TestWHOX(t *testing.T) {
	s := testServer(t)
	addAccount(s, "acct", "pw")
	a := register(t, s, "alice", "sasl")
	login(t, a, "acct", "pw")
	q := register(t, s, "q")
	q.join("#x")
	a.join("#x")
	got := q.run("WHO #x %tcuihsnfdlaor,42")
	var line string
	for _, l := range got {
		if strings.Contains(l, " 354 ") && strings.Contains(l, " alice ") {
			line = l
		}
	}
	want := " 354 q 42 #x alice 255.255.255.255 acct.users.irc.test irc.test alice H 0 " // logged in: account cloak
	if !strings.Contains(line, want) || !strings.Contains(line, " acct n/a :Real alice") {
		t.Errorf("WHOX line %q\nwant it to contain %q", line, want)
	}
	if containsLine(got, " 352 ") {
		t.Errorf("WHOX must not send 352: %v", got)
	}
	got = q.run("WHO q %na")
	if !containsLine(got, " 354 q q 0") {
		t.Errorf("logged-out account placeholder: %v", got)
	}
	if got := q.run("WHO * o"); count(got, " 352 ") != 0 {
		t.Errorf("opers only: %v", got)
	}
}
