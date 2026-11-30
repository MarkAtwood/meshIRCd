package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

// count returns how many lines contain want.
func count(lines []string, want string) int {
	n := 0
	for _, l := range lines {
		if strings.Contains(l, want) {
			n++
		}
	}
	return n
}

// twoSharedChannels puts a and b in #one and #two (and both are in ##), and
// drains both.
func twoSharedChannels(t *testing.T, a, b *testClient) {
	t.Helper()
	for _, ch := range []string{"#one", "#two"} {
		a.join(ch)
		b.join(ch)
	}
	a.sync()
	b.sync()
}

func TestNickChangeSentOncePerPeer(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	b := register(t, s, "bob")
	twoSharedChannels(t, a, b)

	if got := a.run("NICK alicia"); count(got, "NICK alicia") != 1 {
		t.Errorf("alice saw her own NICK %d times: %v", count(got, "NICK alicia"), got)
	}
	b.expect("NICK alicia")
	if got := b.sync(); count(got, "NICK alicia") != 0 {
		t.Errorf("bob saw NICK more than once: %v", got)
	}
}

func TestAwayNotifyOnceAndBareWhenBack(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	b := register(t, s, "bob", "away-notify")
	plain := register(t, s, "carol")
	twoSharedChannels(t, a, b)
	plain.join("#one")
	a.sync()
	b.sync()

	a.run("AWAY :lunch")
	if got := b.expect(" AWAY "); !strings.HasSuffix(got, "AWAY :lunch") {
		t.Errorf("bob: %q", got)
	}
	if got := b.sync(); count(got, " AWAY") != 0 {
		t.Errorf("bob got AWAY twice: %v", got)
	}
	a.run("AWAY")
	if got := b.expect(" AWAY"); !strings.HasSuffix(got, " AWAY") {
		t.Errorf("back should be a bare AWAY, got %q", got)
	}
	if got := plain.sync(); count(got, " AWAY") != 0 {
		t.Errorf("carol has no away-notify but got: %v", got)
	}
}

func TestSETNAME(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", "setname")
	b := register(t, s, "bob", "setname")
	plain := register(t, s, "carol")
	twoSharedChannels(t, a, b)
	plain.sync()

	got := a.run("SETNAME :Alice Liddell")
	if count(got, "SETNAME :Alice Liddell") != 1 {
		t.Errorf("alice: %v", got)
	}
	b.expect("SETNAME :Alice Liddell")
	if got := b.sync(); count(got, "SETNAME") != 0 {
		t.Errorf("bob got SETNAME twice: %v", got)
	}
	if got := plain.sync(); count(got, "SETNAME") != 0 {
		t.Errorf("carol got SETNAME without the cap: %v", got)
	}
	if got := b.run("WHOIS alice"); !containsLine(got, " 311 bob alice alice irc.test * :Alice Liddell") {
		t.Errorf("WHOIS: %v", got)
	}
	if got := a.run("SETNAME :" + strings.Repeat("x", maxRealnameLen+1)); !containsLine(got, "FAIL SETNAME INVALID_REALNAME") {
		t.Errorf("long: %v", got)
	}
}

func TestAccountNotifyOnSASLAfterRegistration(t *testing.T) {
	s := testServer(t)
	s.ircv3.accounts.Register(&Account{Name: "alice", Password: "pw"})
	a := register(t, s, "alice", "sasl")
	b := register(t, s, "bob", "account-notify")
	plain := register(t, s, "carol")
	twoSharedChannels(t, a, b)
	plain.sync()

	a.send("AUTHENTICATE PLAIN")
	a.expect("AUTHENTICATE +")
	a.send("AUTHENTICATE " + base64.StdEncoding.EncodeToString([]byte("alice\x00alice\x00pw")))
	a.expect(" 903 ")
	if got := b.expect(" ACCOUNT "); !strings.HasSuffix(got, " ACCOUNT alice") {
		t.Errorf("bob: %q", got)
	}
	if got := b.sync(); count(got, " ACCOUNT ") != 0 {
		t.Errorf("bob got ACCOUNT twice: %v", got)
	}
	if got := plain.sync(); count(got, " ACCOUNT ") != 0 {
		t.Errorf("carol without account-notify got: %v", got)
	}
}

func TestInviteNotifyAndInviteList(t *testing.T) {
	s := testServer(t)
	op := register(t, s, "op")
	watcher := register(t, s, "watcher", "invite-notify")
	member := register(t, s, "member", "invite-notify")
	guest := register(t, s, "guest")
	op.join("#i")
	watcher.join("#i")
	member.join("#i")
	op.run("MODE #i +o watcher")
	watcher.sync()
	member.sync()

	op.run("INVITE guest #i")
	guest.expect("INVITE guest #i")
	if got := watcher.expect("INVITE guest"); !strings.Contains(got, ":op!") {
		t.Errorf("watcher: %q", got)
	}
	member.expect("INVITE guest #i") // channel not +i, so every member sees it

	op.run("MODE #i +i")
	op.run("INVITE guest2 #i") // no such nick; harmless
	register(t, s, "guest2")
	member.sync()
	op.run("INVITE guest2 #i")
	watcher.expect("INVITE guest2 #i")
	if got := member.sync(); containsLine(got, "INVITE guest2") {
		t.Errorf("non-op saw an invite on a +i channel: %v", got)
	}

	got := guest.run("INVITE")
	if !containsLine(got, " 336 guest #i") || !containsLine(got, " 337 guest ") {
		t.Errorf("INVITE list: %v", got)
	}
}
