package main

import (
	"strings"
	"testing"
)

func TestAccountCloakAndCHGHOST(t *testing.T) {
	s := testServer(t)
	addAccount(s, "Alice", "a long password")
	a := register(t, s, "alice", "sasl", "chghost")
	modern := register(t, s, "bob", "chghost")
	old := register(t, s, "carol")
	for _, c := range []*testClient{a, modern, old} {
		c.join("#c")
	}
	a.run("MODE #c +v alice")
	modern.sync()
	old.sync()

	login(t, a, "Alice", "a long password")
	if l := modern.expect(" CHGHOST "); !strings.HasSuffix(l, "CHGHOST alice alice.users.irc.test") || !strings.HasPrefix(l, ":alice!alice@irc.test ") {
		t.Errorf("CHGHOST: %q", l)
	}
	if got := modern.sync(); count(got, "CHGHOST") != 0 {
		t.Errorf("CHGHOST sent twice: %v", got)
	}

	// The fallback: a QUIT, then a JOIN and the restored status per shared channel.
	// The shared channels come in any order; read until both rejoins are in.
	got := old.until("Changing hostname")
	for !containsLine(got, "JOIN ##") || !containsLine(got, "MODE #c +o") {
		got = append(got, old.expect(" "))
	}
	if !containsLine(got, ":alice!alice@irc.test QUIT :Changing hostname") ||
		!containsLine(got, ":alice!alice@alice.users.irc.test JOIN ##") ||
		!containsLine(got, ":alice!alice@alice.users.irc.test JOIN #c") ||
		!containsLine(got, "MODE #c +ov alice alice") && !containsLine(got, "MODE #c +o") {
		t.Errorf("fallback: %v", got)
	}
	if got := a.run("WHOIS alice"); !containsLine(got, " 311 alice alice alice alice.users.irc.test ") {
		t.Errorf("WHOIS host: %v", got)
	}
}

func TestAccountCloakOff(t *testing.T) {
	s := testServer(t)
	s.accountCloaks = false
	addAccount(s, "alice", "a long password")
	a := register(t, s, "alice", "sasl", "chghost")
	login(t, a, "alice", "a long password")
	if got := a.run("WHOIS alice"); !containsLine(got, " alice irc.test * ") {
		t.Errorf("host changed with cloaks off: %v", got)
	}
}
