package main

import (
	"strings"
	"testing"
)

func TestWHOWAS(t *testing.T) {
	s := testServer(t)
	q := register(t, s, "querier")
	a := register(t, s, "alice")
	a.run("SETNAME :Alice One")
	a.run("NICK alicia")
	a.send("QUIT")
	a.expect("ERROR")

	got := q.run("WHOWAS alice")
	if !containsLine(got, " 314 querier alice alice irc.test * :Real alice") && !containsLine(got, " 314 querier alice alice irc.test * :Alice One") {
		t.Errorf("WHOWAS alice: %v", got)
	}
	if !containsLine(got, " 312 querier alice irc.test :") || !containsLine(got, " 369 querier alice :") {
		t.Errorf("WHOWAS alice shape: %v", got)
	}
	if got := q.run("WHOWAS alicia"); !containsLine(got, " 314 querier alicia ") {
		t.Errorf("WHOWAS alicia (left by QUIT): %v", got)
	}
	got = q.run("WHOWAS nobody,alice 1")
	if !containsLine(got, " 406 querier nobody :") || count(got, " 314 ") != 1 {
		t.Errorf("list and count: %v", got)
	}
	if got := q.run("WHOWAS"); !containsLine(got, " 431 ") {
		t.Errorf("no nick: %v", got)
	}
}

func TestMonitorFollowsANickChange(t *testing.T) {
	s := testServer(t)
	w := register(t, s, "watcher")
	w.run("MONITOR + alicia")
	al := register(t, s, "al")
	al.run("NICK alicia")
	got := w.until(" 730 ")
	if !containsLine(got, " 730 watcher :alicia!al@irc.test") {
		t.Errorf("new nick not reported online with its hostmask: %v", got)
	}
	al.run("NICK alice2")
	if l := w.expect(" 731 "); !strings.HasSuffix(l, ":alicia") {
		t.Errorf("old nick not reported offline: %q", l)
	}
}
