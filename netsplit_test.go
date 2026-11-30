package main

import (
	"strings"
	"testing"
)

func remoteUser(nick string) *RemoteUser {
	return &RemoteUser{URN: "urn:irc:user:peer.example:" + nick, Nick: nick, Ident: nick, Host: "peer.example", Server: "peer.example"}
}

func TestNetsplitAndNetjoinBatches(t *testing.T) {
	s := testServer(t)
	modern := register(t, s, "modern", "batch")
	old := register(t, s, "old")
	modern.join("#f")
	modern.join("#g")
	old.join("#f")
	modern.expect("old!old@irc.test JOIN #f")

	// The peer's users come back after a reconnect: one netjoin batch.
	s.netjoin.open(s, "peer.example")
	for _, ch := range []string{"#f", "#g"} {
		c := s.getChannel(ch)
		c.events <- evRemoteJoin{user: remoteUser("ru1")}
		c.events <- evRemoteJoin{user: remoteUser("ru2")}
	}
	for _, ch := range []string{"#f", "#g"} { // let both channels take their joins
		done := make(chan struct{})
		s.getChannel(ch).events <- evBarrier{done: done}
		<-done
	}
	if got := modern.sync(); containsLine(got, "JOIN") {
		t.Fatalf("JOINs not held for the netjoin: %v", got)
	}
	s.netjoin.flush(s, "peer.example")
	got := modern.until("BATCH -")
	if !containsLine(got, "netjoin irc.test peer.example") || count(got, "JOIN #") != 4 {
		t.Errorf("netjoin: %v", got)
	}
	if got := old.until("ru2!ru2@peer.example JOIN #f"); containsLine(got, "BATCH") {
		t.Errorf("a client without batch got one: %v", got)
	}

	// The peer drops: one QUIT per user per client, in one netsplit batch.
	s.netsplit("peer.example")
	got = modern.until("BATCH -")
	if !containsLine(got, "netsplit irc.test peer.example") || count(got, " QUIT :irc.test peer.example") != 2 {
		t.Errorf("netsplit: %v", got)
	}
	for _, l := range got {
		if strings.Contains(l, " QUIT ") && !strings.HasPrefix(l, "@batch=") {
			t.Errorf("QUIT outside the batch: %q", l)
		}
	}
	// They are gone from the channel.
	reply := make(chan int, 1)
	s.getChannel("#f").events <- evCountRemote{reply: reply}
	if n := <-reply; n != 0 {
		t.Errorf("%d split users remain in #f", n)
	}
}

// evCountRemote reports a channel's remote member count, for tests.
type evCountRemote struct{ reply chan int }

func (ev evCountRemote) handle(ch *Channel) { ev.reply <- len(ch.remoteMembers) }

func TestRemoteMembersAreListed(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	a.join("#r")
	s.getChannel("#r").events <- evRemoteJoin{user: remoteUser("faraway")}
	a.expect("faraway!faraway@peer.example JOIN #r")
	a.send("NAMES #r")
	if got := a.until(" 366 "); !containsLine(got, "faraway") {
		t.Errorf("NAMES: %v", got)
	}
	if got := a.run("WHO #r"); !containsLine(got, " 352 alice #r faraway peer.example peer.example faraway H :1 ") {
		t.Errorf("WHO: %v", got)
	}
	if got := a.run("WHO #r %cnsh"); !containsLine(got, " 354 alice #r peer.example peer.example faraway") {
		t.Errorf("WHOX: %v", got)
	}
	if got := a.run("LIST #r"); !containsLine(got, " 322 alice #r 2 ") {
		t.Errorf("LIST count: %v", got)
	}
}
