package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestNAMESPrefixesAndUserhost(t *testing.T) {
	s := testServer(t)
	op := register(t, s, "op")
	multi := register(t, s, "multi", "multi-prefix", "userhost-in-names")
	plain := register(t, s, "plain")
	op.join("#n")
	multi.join("#n")
	plain.join("#n")
	op.run("MODE #n +v op") // op is now @ and +
	op.sync()

	multi.send("NAMES #n")
	got := multi.until(" 366 ")
	if !containsLine(got, "@+op!op@irc.test") {
		t.Errorf("multi-prefix+userhost: %v", got)
	}
	plain.sync()
	plain.send("NAMES #n")
	l := plain.expect(" 353 ")
	if !strings.Contains(l, ":@op ") || strings.Contains(l, "@+op") || strings.Contains(l, "op!op@") {
		t.Errorf("plain 353: %q", l)
	}

	multi.send("WHO #n")
	if got := multi.until(" 315 "); !containsLine(got, " op H@+ :0 ") {
		t.Errorf("WHO multi-prefix: %v", got)
	}
}

func TestNAMESSplitsLongReplies(t *testing.T) {
	s := testServer(t)
	first := register(t, s, "u00")
	first.join("#big")
	for i := 1; i < 60; i++ {
		c := register(t, s, fmt.Sprintf("user%02d_with_long_nick", i), "userhost-in-names")
		c.join("#big")
	}
	first.sync()
	first.send("NAMES #big")
	lines := first.until(" 366 ")
	n353, names := 0, 0
	for _, l := range lines {
		if strings.Contains(l, " 353 ") {
			n353++
			if len(l)+2 > maxLineLen {
				t.Errorf("353 is %d octets", len(l)+2)
			}
			names += len(strings.Fields(strings.SplitN(l, " :", 2)[1]))
		}
	}
	if n353 < 2 || names != 60 {
		t.Errorf("want >1 353 lines carrying 60 names, got %d lines, %d names", n353, names)
	}
}
