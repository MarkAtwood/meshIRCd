package main

import "testing"

const histCap = "draft/chathistory"

// The bug in ircd-cvhe: alice leaves, mallory takes her nick, and reads her
// DMs with bob.
func TestDMHistoryDoesNotPassWithANick(t *testing.T) {
	s := testServer(t)
	alice := register(t, s, "alice", histCap)
	bob := register(t, s, "bob", histCap)
	alice.send("PRIVMSG bob :secret for bob")
	bob.expect("secret for bob")
	alice.send("QUIT")
	alice.expect("ERROR")
	bob.sync()

	mallory := register(t, s, "alice", histCap)
	if got := mallory.run("CHATHISTORY LATEST bob * 50"); containsLine(got, "secret") {
		t.Fatalf("the new holder of the nick read the old one's DMs: %v", got)
	}
	if got := mallory.run("CHATHISTORY LATEST * * 50"); containsLine(got, "secret") {
		t.Fatalf("LATEST * leaked: %v", got)
	}
	// bob still has his side, found by alice's last nick.
	if got := bob.run("CHATHISTORY LATEST alice * 50"); !containsLine(got, "secret for bob") {
		t.Fatalf("bob lost his own history: %v", got)
	}
}

func TestDMHistoryFollowsTheAccount(t *testing.T) {
	s := testServer(t)
	s.ircv3.accounts.Register(&Account{Name: "alice", Password: "pw"})
	phone := register(t, s, "alice", histCap, "sasl")
	login(t, phone, "alice", "pw")
	bob := register(t, s, "bob", histCap)
	phone.send("PRIVMSG bob :from the phone")
	bob.expect("from the phone")

	laptop := register(t, s, "alice_", histCap, "sasl")
	login(t, laptop, "alice", "pw")
	if got := laptop.run("CHATHISTORY LATEST bob * 50"); !containsLine(got, "from the phone") {
		t.Fatalf("the account's other connection lacks its DMs: %v", got)
	}
}
