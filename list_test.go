package main

import (
	"fmt"
	"testing"
)

func TestLISTTopicsFiltersAndSecrecy(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	b := register(t, s, "bob")
	out := register(t, s, "outsider")
	a.join("#big")
	b.join("#big")
	a.run("TOPIC #big :the big room")
	a.join("#small")
	a.join("#secret")
	a.run("MODE #secret +s")
	a.join("#priv")
	a.run("TOPIC #priv :private topic")
	a.run("MODE #priv +p")

	got := out.run("LIST")
	if !containsLine(got, " 321 ") || !containsLine(got, " 322 outsider #big 2 :the big room") || !containsLine(got, " 323 ") {
		t.Errorf("LIST: %v", got)
	}
	if containsLine(got, "#secret") {
		t.Errorf("secret channel listed to a non-member: %v", got)
	}
	if !containsLine(got, " 322 outsider #priv 1 :") || containsLine(got, "private topic") {
		t.Errorf("+p should be listed without its topic: %v", got)
	}
	if got := a.run("LIST"); !containsLine(got, "#secret") {
		t.Errorf("member does not see own secret channel: %v", got)
	}

	for param, want := range map[string][]string{
		">1":          {"##", "#big"}, // everyone is in ##
		"<2":          {"#small", "#priv"},
		"#sm*":        {"#small"},
		"!#*i*":       {"##", "#small"},
		"#big,#small": {"#big", "#small"},
		"C<60":        {"##", "#big", "#small", "#priv"},
		"C>60":        {},
		"T<60":        {"#big", "#priv"},
	} {
		got := out.run("LIST " + param)
		if n := count(got, " 322 "); n != len(want) {
			t.Errorf("LIST %s: want %v, got %v", param, want, got)
			continue
		}
		for _, w := range want {
			if !containsLine(got, fmt.Sprintf(" 322 outsider %s ", w)) {
				t.Errorf("LIST %s lacks %s: %v", param, w, got)
			}
		}
	}
}

func TestNAMESVisibility(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	ghost := register(t, s, "ghost")
	out := register(t, s, "outsider")
	a.join("#v")
	ghost.join("#v")
	ghost.run("MODE ghost +i")
	got := out.run("NAMES #v")
	if !containsLine(got, "alice") || containsLine(got, "ghost") {
		t.Errorf("non-member sees an invisible member: %v", got)
	}
	a.run("MODE #v +s")
	if got := out.run("NAMES #v"); containsLine(got, " 353 ") || !containsLine(got, " 366 outsider #v ") {
		t.Errorf("secret NAMES to a non-member: %v", got)
	}
	got = a.run("NAMES")
	if !containsLine(got, " 353 alice @ #v ") || !containsLine(got, " 366 alice * :") {
		t.Errorf("NAMES with no channel: %v", got)
	}
	if got := out.run("NAMES"); containsLine(got, "#v") {
		t.Errorf("NAMES without channel showed a secret channel: %v", got)
	}
}
