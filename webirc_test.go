package main

import "testing"

func TestWEBIRC(t *testing.T) {
	s := testServer(t)
	s.webircPassword = "gw-secret"
	c := connect(t, s)
	c.nick = "webuser"
	c.send("WEBIRC gw-secret kiwi user.example 203.0.113.7")
	c.send("NICK webuser")
	c.send("USER w 0 * :w")
	c.expect(" 001 ")
	c.expect(" 366 webuser ## ")
	got := c.run("MODE webuser")
	if containsLine(got, "Z") {
		t.Errorf("a gateway user without the secure flag got +Z: %v", got)
	}
	cl := s.getClient("webuser")
	if ip := cl.peerIP(); ip == nil || ip.String() != "203.0.113.7" {
		t.Errorf("peerIP = %v", ip)
	}

	bad := connect(t, s)
	bad.send("WEBIRC wrong kiwi h 203.0.113.8")
	bad.expect("FAIL WEBIRC INVALID_PASSWORD")

	late := register(t, s, "late")
	if got := late.run("WEBIRC gw-secret kiwi h 203.0.113.9"); !containsLine(got, "must be the first command") {
		t.Errorf("WEBIRC after registration: %v", got)
	}
}

func TestWEBIRCRefusedWithoutPassword(t *testing.T) {
	s := testServer(t)
	c := connect(t, s)
	c.send("WEBIRC anything kiwi h 203.0.113.7")
	c.expect("WEBIRC is not accepted here")
}
