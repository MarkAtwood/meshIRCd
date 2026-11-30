package main

import (
	"strings"
	"testing"
)

func TestUTF8OnlyRejectsInvalid(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	b := register(t, s, "bob")
	got := a.run("PRIVMSG bob :caf\xe9")
	if !containsLine(got, "FAIL PRIVMSG INVALID_UTF8 :") {
		t.Errorf("got %v", got)
	}
	if got := b.sync(); containsLine(got, "caf") {
		t.Errorf("invalid UTF-8 relayed: %v", got)
	}
	a.send("PRIVMSG bob :café ☕")
	b.expect("café ☕")
}

func TestTruncateUTF8(t *testing.T) {
	s := strings.Repeat("é", 10) // 20 octets
	if got := truncateUTF8(s, 5); got != "éé" {
		t.Errorf("got %q", got)
	}
	if got := truncateUTF8("abc", 5); got != "abc" {
		t.Errorf("got %q", got)
	}
}
