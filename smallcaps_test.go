package main

import "testing"

func TestNoImplicitNames(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	a.send("CAP REQ :draft/no-implicit-names") // after registration, so the auto-join's NAMES still came
	a.expect(" ACK ")
	a.send("JOIN #q")
	a.expect("JOIN #q")
	if got := a.sync(); containsLine(got, " 353 ") || containsLine(got, " 366 ") {
		t.Errorf("implicit NAMES sent: %v", got)
	}
	a.send("NAMES #q")
	a.expect(" 366 alice #q ")
}

func TestPreAway(t *testing.T) {
	s := testServer(t)
	w := register(t, s, "watcher", "away-notify")
	c := connect(t, s)
	c.nick = "bouncer"
	c.send("CAP LS 302")
	c.send("CAP REQ :draft/pre-away")
	c.expect(" ACK ")
	c.send("AWAY *")
	c.send("NICK bouncer")
	c.send("USER b 0 * :b")
	c.send("CAP END")
	c.expect(" 001 ")
	c.expect(" 366 bouncer ## ")
	if got := w.run("WHOIS bouncer"); !containsLine(got, " 301 watcher bouncer :*") {
		t.Errorf("pre-registration AWAY * not kept: %v", got)
	}
}

func TestExtendedMonitor(t *testing.T) {
	s := testServer(t)
	m := register(t, s, "watcher", "extended-monitor", "away-notify", "setname")
	plain := register(t, s, "plainwatch", "away-notify")
	a := register(t, s, "alice")
	a.run("PART ##") // share no channel with anyone
	m.run("PART ##")
	plain.run("PART ##")
	m.run("MONITOR + alice")
	plain.run("MONITOR + alice")

	a.run("AWAY :gone")
	m.expect("alice!alice@irc.test AWAY :gone")
	if got := plain.sync(); containsLine(got, " AWAY ") {
		t.Errorf("a monitor without extended-monitor got AWAY: %v", got)
	}
	a.run("SETNAME :Alice X")
	m.expect("SETNAME :Alice X")
}
