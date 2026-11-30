package main

import (
	"strings"
	"testing"
)

func TestConnectionModesAndUMODEIS(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	if got := a.run("MODE alice"); !containsLine(got, " 221 alice +Zx") {
		t.Errorf("221: %v", got)
	}
	if got := a.run("MODE alice -Zx+o"); containsLine(got, "MODE alice") {
		t.Errorf("server-fixed modes changed: %v", got)
	}
	if got := a.run("MODE alice +iDs"); !containsLine(got, "MODE alice +iD") || containsLine(got, "s") && containsLine(got, "+iDs") {
		t.Errorf("+s without oper, or a wrong change string: %v", got)
	}
	b := register(t, s, "bob")
	if got := b.run("WHOIS alice"); !containsLine(got, " 671 bob alice :") {
		t.Errorf("671: %v", got)
	}
}

func TestUserModeR(t *testing.T) {
	s := testServer(t)
	s.ircv3.accounts.Register(&Account{Name: "carol", Password: "pw"})
	a := register(t, s, "alice")
	b := register(t, s, "bob")
	carol := register(t, s, "carol", "sasl")
	login(t, carol, "carol", "pw")
	a.run("MODE alice +R")
	if got := b.run("PRIVMSG alice :hi"); !containsLine(got, " 486 bob alice :") {
		t.Errorf("unauthenticated sender: %v", got)
	}
	carol.send("PRIVMSG alice :hello from carol")
	a.expect("hello from carol")
	if got := a.sync(); containsLine(got, ":hi") {
		t.Errorf("+R let an unauthenticated message through: %v", got)
	}
}

func TestUserModeT(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	b := register(t, s, "bob")
	a.run("MODE alice +T")
	if got := b.run("PRIVMSG alice :\x01VERSION\x01"); !containsLine(got, " 531 bob alice :") {
		t.Errorf("CTCP to +T: %v", got)
	}
	b.send("PRIVMSG alice :\x01ACTION waves\x01")
	a.expect("ACTION waves")
	if got := a.sync(); containsLine(got, "VERSION") {
		t.Errorf("+T let a CTCP through: %v", got)
	}
}

func TestUserModeGAndACCEPT(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	b := register(t, s, "bob")
	a.run("MODE alice +g")
	got := b.run("PRIVMSG alice :let me in")
	if !containsLine(got, " 716 bob alice :") || !containsLine(got, " 717 bob alice :") {
		t.Errorf("blocked sender: %v", got)
	}
	if l := a.expect(" 718 "); !strings.Contains(l, "bob bob@irc.test :") {
		t.Errorf("718: %q", l)
	}
	if got := a.sync(); containsLine(got, "let me in") {
		t.Errorf("+g let a message through: %v", got)
	}
	// The notice to the target is not repeated within the period.
	b.run("PRIVMSG alice :again")
	if got := a.sync(); containsLine(got, " 718 ") {
		t.Errorf("718 repeated: %v", got)
	}

	a.run("ACCEPT bob")
	if got := a.run("ACCEPT bob"); !containsLine(got, " 457 ") {
		t.Errorf("duplicate accept: %v", got)
	}
	if got := a.run("ACCEPT *"); !containsLine(got, " 281 alice :bob") || !containsLine(got, " 282 ") {
		t.Errorf("list: %v", got)
	}
	b.send("PRIVMSG alice :accepted now")
	a.expect("accepted now")

	// A later holder of the nick is not accepted.
	b.send("QUIT")
	b.expect("ERROR")
	impostor := register(t, s, "bob")
	if got := impostor.run("PRIVMSG alice :I am bob"); !containsLine(got, " 716 ") {
		t.Errorf("the new holder of an accepted nick got through: %v", got)
	}
	if got := a.run("ACCEPT -nobody"); !containsLine(got, " 401 ") {
		t.Errorf("remove unknown: %v", got)
	}
}

func TestUserModeD(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	deaf := register(t, s, "deaf")
	plain := register(t, s, "carol")
	for _, c := range []*testClient{a, deaf, plain} {
		c.join("#d")
	}
	deaf.run("MODE deaf +D")
	a.send("PRIVMSG #d :anyone?")
	plain.expect("anyone?")
	if got := deaf.sync(); containsLine(got, "anyone?") {
		t.Errorf("+D received a channel message: %v", got)
	}
	a.send("PRIVMSG deaf :direct")
	deaf.expect("direct") // +D does not block private messages
}

func TestUserModeIAndSecretChannelsInWHOIS(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	b := register(t, s, "bob")
	a.join("#open")
	a.join("#hidden")
	a.run("MODE #hidden +s")
	got := b.run("WHOIS alice")
	if !containsLine(got, "#open") || containsLine(got, "#hidden") {
		t.Errorf("secret channel shown to a non-member: %v", got)
	}
	a.run("MODE alice +I")
	// ## is shared (everyone auto-joins it), so only #open is hidden.
	if got := b.run("WHOIS alice"); containsLine(got, "#open") || !containsLine(got, "##") {
		t.Errorf("+I: %v", got)
	}
	b.join("#open")
	if got := b.run("WHOIS alice"); !containsLine(got, "#open") || containsLine(got, "#hidden") {
		t.Errorf("+I should show shared channels: %v", got)
	}
}

func TestLUSERSCountsInvisibleAndOpers(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	register(t, s, "bob")
	a.run("MODE alice +i")
	a.run("OPER alice operpass")
	got := a.run("LUSERS")
	if !containsLine(got, "There are 1 users and 1 invisible") || !containsLine(got, " 252 alice 1 :") {
		t.Errorf("LUSERS: %v", got)
	}
}

func TestServerNoticesToOpers(t *testing.T) {
	s := testServer(t)
	o := register(t, s, "oper")
	o.run("OPER oper operpass")
	o.run("MODE oper +s")
	register(t, s, "newbie")
	if l := o.expect("*** Notice -- Client connecting: newbie"); !strings.Contains(l, "NOTICE oper") {
		t.Errorf("%q", l)
	}
}
