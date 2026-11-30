package main

import (
	"strings"
	"testing"
)

func TestStandardRepliesShape(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", "standard-replies", "draft/chathistory", "batch")

	got := a.run("CHATHISTORY LATEST #nowhere * 10")
	if len(got) != 1 || !strings.HasSuffix(got[0], "FAIL CHATHISTORY INVALID_TARGET LATEST #nowhere :No such channel") {
		t.Fatalf("want one INVALID_TARGET FAIL and no batch, got:\n%s", strings.Join(got, "\n"))
	}

	b := register(t, s, "bob")
	b.join("#priv")
	a.expect("JOIN ##") // bob's auto-join, seen by alice
	a.sync()
	got = a.run("CHATHISTORY BEFORE #priv * 10")
	if len(got) != 1 || !strings.Contains(got[0], "FAIL CHATHISTORY INVALID_TARGET BEFORE #priv :") {
		t.Fatalf("non-member: got:\n%s", strings.Join(got, "\n"))
	}

	got = a.run("CHATHISTORY NOPE #priv 10")
	if !containsLine(got, "FAIL CHATHISTORY INVALID_PARAMS NOPE :") {
		t.Fatalf("unknown subcommand: got:\n%s", strings.Join(got, "\n"))
	}
}

func TestStandardReplyDropsUnsafeContext(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", "draft/metadata-2", "batch")
	got := a.run("METADATA * BOGUS")
	if !containsLine(got, "FAIL METADATA SUBCOMMAND_INVALID BOGUS :") {
		t.Fatalf("got:\n%s", strings.Join(got, "\n"))
	}
}
