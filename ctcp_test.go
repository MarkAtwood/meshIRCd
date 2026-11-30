package main

import "testing"

func TestCTCPToTheServer(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	for q, want := range map[string]string{
		"VERSION":    "\x01VERSION meshIRCd " + serverVersion + "\x01",
		"PING 12345": "\x01PING 12345\x01",
		"SOURCE":     "\x01SOURCE " + sourceURL + "\x01",
		"CLIENTINFO": "\x01CLIENTINFO CLIENTINFO PING SOURCE TIME VERSION\x01",
		"TIME":       "\x01TIME 20",
	} {
		if got := a.run("PRIVMSG irc.test :\x01" + q + "\x01"); !containsLine(got, ":irc.test NOTICE alice :"+want) {
			t.Errorf("%s: %v", q, got)
		}
	}
	if got := a.run("PRIVMSG irc.test :\x01FROBNICATE\x01"); len(got) != 0 {
		t.Errorf("unknown CTCP was answered: %v", got)
	}
	if got := a.run("PRIVMSG irc.test :hello"); len(got) != 0 {
		t.Errorf("plain text to the server was answered: %v", got)
	}
}

func TestCTCPBetweenUsersPassesUntouched(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	b := register(t, s, "bob")
	a.send("PRIVMSG bob :\x01ACTION waves\x01")
	b.expect(":\x01ACTION waves\x01")
	a.send("PRIVMSG bob :\x01PING 1 2 3\x01")
	b.expect(":\x01PING 1 2 3\x01")
	b.send("NOTICE alice :\x01PING 1 2 3\x01")
	a.expect("NOTICE alice :\x01PING 1 2 3\x01")
}
