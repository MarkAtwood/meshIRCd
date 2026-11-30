package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestServerQueries(t *testing.T) {
	s := testServer(t)
	s.admin = "ops@example.org"
	a := register(t, s, "alice")
	for cmd, wants := range map[string][]string{
		"ADMIN":     {" 256 alice irc.test :", " 259 alice :ops@example.org"},
		"INFO":      {" 371 alice :meshIRCd ", " 374 alice :"},
		"LINKS":     {" 364 alice irc.test irc.test :0 TestNet", " 365 alice * :"},
		"STATS u":   {" 242 alice :Server Up 0 days", " 219 alice u :"},
		"STATS m":   {" 212 alice PING ", " 219 alice m :"},
		"STATS l":   {" 481 alice :", " 219 alice l :"},
		"HELP":      {" 704 alice * :", " 705 alice * :", " 706 alice * :"},
		"HELP who":  {" 705 alice WHO :WHO <mask>"},
		"HELP nope": {" 524 alice NOPE :"},
		"USERS":     {" 446 alice :"},
		"SUMMON x":  {" 445 alice :"},
		"VERSION":   {" 351 alice ", " 005 alice "},
		"TRACE":     {" 205 alice User users alice!alice@irc.test", " 262 alice irc.test "},
		"SERVLIST":  {" 235 alice "},
		"SQUERY x":  {" 408 alice x :"},
	} {
		got := a.run(cmd)
		for _, w := range wants {
			if !containsLine(got, w) {
				t.Errorf("%s lacks %q: %v", cmd, w, got)
			}
		}
	}
}

func TestOperatorVerbs(t *testing.T) {
	s := testServer(t)
	dir := t.TempDir()
	motd := filepath.Join(dir, "motd.txt")
	os.WriteFile(motd, []byte("first motd"), 0o600)
	s.reload.motdPath = motd
	s.loadMOTD()

	user := register(t, s, "user")
	oper := register(t, s, "oper")
	listener := register(t, s, "listener")
	listener.run("MODE listener +w")

	for _, cmd := range []string{"WALLOPS :hi", "REHASH", "CONNECT peer.example", "SQUIT peer.example", "RESTART", "DIE", "KILL listener :x"} {
		if got := user.run(cmd); !containsLine(got, " 481 user :") {
			t.Errorf("%s by a non-operator: %v", cmd, got)
		}
	}

	oper.run("OPER oper operpass")
	oper.send("WALLOPS :maintenance at noon")
	listener.expect(":oper!oper@irc.test WALLOPS :maintenance at noon")
	if got := user.sync(); containsLine(got, "WALLOPS") {
		t.Errorf("WALLOPS reached a user without +w: %v", got)
	}

	os.WriteFile(motd, []byte("second motd"), 0o600)
	if got := oper.run("REHASH"); !containsLine(got, " 382 oper ") {
		t.Errorf("REHASH: %v", got)
	}
	if got := user.run("MOTD"); !containsLine(got, "second motd") {
		t.Errorf("MOTD after REHASH: %v", got)
	}
	if got := oper.run("CONNECT peer.example"); !containsLine(got, " 402 oper peer.example :") {
		t.Errorf("CONNECT to an unknown peer: %v", got)
	}
	if got := oper.run("RESTART"); !containsLine(got, "disabled") {
		t.Errorf("RESTART: %v", got)
	}
	if got := oper.run("TRACE"); count(got, " 205 ")+count(got, " 204 ") != 3 {
		t.Errorf("operator TRACE should list everyone: %v", got)
	}
}

func TestKILLTellsChannelsWhy(t *testing.T) {
	s := testServer(t)
	oper := register(t, s, "oper")
	victim := register(t, s, "victim")
	watcher := register(t, s, "watcher")
	victim.join("#k")
	watcher.join("#k")
	oper.run("OPER oper operpass")
	oper.send("KILL victim :spamming")
	victim.expect("KILL victim :spamming")
	if l := watcher.expect("victim!victim@irc.test QUIT"); !containsLine([]string{l}, "Killed (oper (spamming))") {
		t.Errorf("QUIT reason: %q", l)
	}
}
