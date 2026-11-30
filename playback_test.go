package main

import (
	"testing"
	"time"
)

func TestEventPlayback(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", "draft/chathistory", "batch", "draft/event-playback")
	plain := register(t, s, "carol", "draft/chathistory", "batch")
	b := register(t, s, "bob")
	a.join("#e")
	plain.join("#e")
	b.join("#e")
	a.run("TOPIC #e :hello topic")
	a.run("PRIVMSG #e :a message")
	b.run("PART #e :bye")
	a.expect("PART #e :bye")
	plain.expect("PART #e :bye")
	a.sync()
	plain.sync()

	got := a.run("CHATHISTORY LATEST #e * 50")
	for _, want := range []string{" JOIN #e", "TOPIC #e :hello topic", "PRIVMSG #e :a message", "bob!bob@irc.test PART #e :bye"} {
		if !containsLine(got, want) {
			t.Errorf("event-playback client lacks %q: %v", want, got)
		}
	}
	got = plain.run("CHATHISTORY LATEST #e * 50")
	if !containsLine(got, "a message") || containsLine(got, " JOIN ") || containsLine(got, " PART ") || containsLine(got, " TOPIC ") {
		t.Errorf("a client without event-playback got events: %v", got)
	}
}

func TestChathistoryTargets(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", "draft/chathistory", "batch")
	b := register(t, s, "bob")
	a.join("#t1")
	a.run("PRIVMSG #t1 :x")
	a.join("#quiet") // no messages: not a target
	a.run("PRIVMSG bob :dm")
	b.expect(":dm")

	from := time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000Z")
	to := time.Now().Add(time.Hour).UTC().Format("2006-01-02T15:04:05.000Z")
	got := a.run("CHATHISTORY TARGETS timestamp=" + from + " timestamp=" + to + " 10")
	if !containsLine(got, "BATCH +") || !containsLine(got, "draft/chathistory-targets") {
		t.Errorf("no targets batch: %v", got)
	}
	if !containsLine(got, "CHATHISTORY TARGETS #t1 20") || !containsLine(got, "CHATHISTORY TARGETS bob 20") || containsLine(got, "#quiet") {
		t.Errorf("targets: %v", got)
	}
	if got := a.run("CHATHISTORY TARGETS * * 10"); !containsLine(got, "FAIL CHATHISTORY INVALID_PARAMS TARGETS") {
		t.Errorf("bad params: %v", got)
	}
}
