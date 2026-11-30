package main

import "testing"

func TestRENAME(t *testing.T) {
	s := testServer(t)
	op := register(t, s, "op", "draft/channel-rename", "draft/chathistory")
	modern := register(t, s, "modern", "draft/channel-rename")
	old := register(t, s, "old")
	for _, c := range []*testClient{op, modern, old} {
		c.join("#before")
	}
	op.run("TOPIC #before :kept topic")
	op.run("PRIVMSG #before :history line")
	modern.sync()
	old.sync()

	modern.send("RENAME #before #after") // not an op
	modern.expect(" 482 ")
	op.send("RENAME #before #after :tidying up")
	op.expect(":op!op@irc.test RENAME #before #after :tidying up")
	modern.expect("RENAME #before #after :tidying up")
	got := old.until(" 366 old #after ")
	if !containsLine(got, ":old!old@irc.test PART #before :tidying up") || !containsLine(got, "JOIN #after") || !containsLine(got, " 332 old #after :kept topic") {
		t.Errorf("fallback: %v", got)
	}

	// State moved with it.
	if h := op.run("CHATHISTORY LATEST #after * 10"); !containsLine(h, "PRIVMSG #after :history line") {
		t.Errorf("history did not move: %v", h)
	}
	op.send("PRIVMSG #after :still here")
	old.expect("PRIVMSG #after :still here")
	if got := old.run("WHOIS op"); !containsLine(got, "#after") {
		t.Errorf("WHOIS channel list: %v", got)
	}

	late := register(t, s, "late")
	late.send("JOIN #before")
	late.expect("FAIL JOIN CHANNEL_RENAMED #before #after")

	op.send("RENAME #after #again")
	op.expect("FAIL RENAME CANNOT_RENAME #after #again") // the cooldown
}

func TestRENAMEErrors(t *testing.T) {
	s := testServer(t)
	op := register(t, s, "op", "draft/channel-rename")
	op.join("#a")
	op.join("#b")
	op.send("RENAME #a #b")
	op.expect("FAIL RENAME CHANNEL_NAME_IN_USE #a #b")
	op.send("RENAME #a bad")
	op.expect("FAIL RENAME CANNOT_RENAME #a bad")
	// A change of case is allowed and needs no fallback.
	op.send("RENAME #a #A")
	op.expect("RENAME #a #A")
}
