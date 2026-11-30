package main

import (
	"strings"
	"testing"
)

func setupChan(t *testing.T) (*Server, *testClient, *testClient) {
	t.Helper()
	s := testServer(t)
	op := register(t, s, "op")
	u := register(t, s, "user")
	op.join("#c")
	return s, op, u
}

func TestBanExceptionAndBannedSpeech(t *testing.T) {
	s, op, u := setupChan(t)
	u.join("#c")
	op.run("MODE #c +b user!*@*")
	// Already inside, but banned: may not speak.
	u.send("PRIVMSG #c :hello")
	u.expect(" 404 user #c :Cannot send to channel (+b)")
	op.run("MODE #c +e *!user@*")
	u.send("PRIVMSG #c :excepted")
	op.expect("excepted")

	other := register(t, s, "banned")
	op.run("MODE #c +b banned!*@*")
	other.send("JOIN #c")
	other.expect(" 474 banned #c :")

	op.send("MODE #c +b")
	got := op.until(" 368 ")
	if !containsLine(got, " 367 op #c user!*@* op!op@irc.test ") || !containsLine(got, " 368 ") {
		t.Errorf("ban list: %v", got)
	}
	u.send("MODE #c e")
	if got := u.until(" 349 "); !containsLine(got, " 348 user #c *!user@* ") {
		t.Errorf("exception list: %v", got)
	}
}

func TestInviteExceptionAndAccountExtban(t *testing.T) {
	s, op, _ := setupChan(t)
	addAccount(s, "trusted", "a long password")
	tr := register(t, s, "tr", "sasl")
	login(t, tr, "trusted", "a long password")
	op.run("MODE #c +i")
	op.run("MODE #c +I ~a:trust*")
	tr.join("#c") // let in by +I ~a:
	stranger := register(t, s, "stranger")
	stranger.send("JOIN #c")
	stranger.expect(" 473 stranger #c :")

	op.run("MODE #c +b ~a")
	newcomer := register(t, s, "newcomer")
	op.run("INVITE newcomer #c")
	newcomer.join("#c") // not logged in, so ~a does not match
}

func TestQuietAndRegisteredModes(t *testing.T) {
	s, op, u := setupChan(t)
	u.join("#c")
	op.run("MODE #c +q user!*@*")
	u.send("PRIVMSG #c :shh")
	u.expect("(+q)")
	op.send("MODE #c q")
	if got := op.until(" 729 "); !containsLine(got, " 728 op #c q user!*@* ") {
		t.Errorf("quiet list: %v", got)
	}
	op.run("MODE #c -q user!*@*")

	op.run("MODE #c +M")
	u.send("PRIVMSG #c :anon")
	u.expect("(+M)")
	op.run("MODE #c +v user")
	u.send("PRIVMSG #c :voiced")
	op.expect("voiced")

	op.run("MODE #c +R")
	late := register(t, s, "late")
	late.send("JOIN #c")
	late.expect(" 477 late #c :")
}

func TestCTCPColourAndNoticeModes(t *testing.T) {
	_, op, u := setupChan(t)
	u.join("#c")
	op.run("MODE #c +CcT")
	u.send("PRIVMSG #c :\x01VERSION\x01")
	u.expect("(+C)")
	u.send("PRIVMSG #c :\x01ACTION waves\x01")
	op.expect("ACTION waves")
	u.send("PRIVMSG #c :\x02bold\x02 \x0304,12red\x03 plain")
	if l := op.expect("plain"); !strings.HasSuffix(l, ":bold red plain") {
		t.Errorf("+c did not strip: %q", l)
	}
	u.send("NOTICE #c :a notice")
	if got := op.sync(); containsLine(got, "a notice") {
		t.Errorf("+T let a NOTICE through: %v", got)
	}
}

func TestListLimitAndISupport(t *testing.T) {
	s, op, _ := setupChan(t)
	for i := 0; i < maxListEntries; i++ {
		op.send("MODE #c +b x" + strings.Repeat("y", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "!*@*")
	}
	op.sync()
	op.send("MODE #c +b last!*@*")
	op.expect(" 478 op #c last!*@* :")
	c := connect(t, s)
	c.send("NICK z")
	c.send("USER z 0 * :z")
	got := c.until(" 422 ")
	for _, tok := range []string{"CHANMODES=beIq,k,l,CMRTcimnpst", "EXCEPTS=e", "INVEX=I", "EXTBAN=~,a", "MAXLIST=beIq:100"} {
		if !containsLine(got, tok) {
			t.Errorf("005 lacks %s", tok)
		}
	}
}
