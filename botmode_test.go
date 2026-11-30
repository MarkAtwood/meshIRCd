package main

import (
	"strings"
	"testing"
)

func TestBotMode(t *testing.T) {
	s := testServer(t)
	bot := register(t, s, "robo")
	a := register(t, s, "alice", "message-tags")
	plain := register(t, s, "carol")
	bot.join("#c")
	a.join("#c")
	plain.join("#c")

	if got := bot.run("MODE robo +B"); !containsLine(got, "MODE robo +B") {
		t.Fatalf("+B: %v", got)
	}
	if got := a.run("WHOIS robo"); !containsLine(got, " 335 alice robo :") {
		t.Errorf("WHOIS 335: %v", got)
	}
	a.send("WHO #c")
	if got := a.until(" 315 "); !containsLine(got, " robo HB") {
		t.Errorf("WHO flag: %v", got)
	}
	bot.send("PRIVMSG #c :beep")
	if l := a.expect(":beep"); !strings.HasPrefix(l, "@bot ") && !strings.Contains(l, ";bot") && !strings.Contains(l, "@bot;") {
		t.Errorf("no bot tag for a message-tags client: %q", l)
	}
	if l := plain.expect(":beep"); strings.HasPrefix(l, "@") {
		t.Errorf("tags for a client without message-tags: %q", l)
	}
	// A client cannot pass itself off as a bot through tags.
	a.send("@bot PRIVMSG #c :not a bot")
	if l := plain.expect("not a bot"); strings.Contains(l, "bot ") && strings.HasPrefix(l, "@") {
		t.Errorf("client-set bot tag relayed: %q", l)
	}
}

func TestUserModeRIsServerOnlyAndUnknownFlagDoesNotHang(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	if got := a.run("MODE alice +r"); containsLine(got, "+r") {
		t.Errorf("a user granted themselves +r: %v", got)
	}
	// Used to deadlock: the error was sent while holding the client lock.
	if got := a.run("MODE alice +x"); !containsLine(got, " 501 ") {
		t.Errorf("unknown flag: %v", got)
	}
	a.run("MODE alice") // still answering
}
