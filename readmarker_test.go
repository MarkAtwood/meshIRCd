package main

import (
	"encoding/base64"
	"testing"
)

func login(t *testing.T, c *testClient, account, password string) {
	t.Helper()
	c.send("AUTHENTICATE PLAIN")
	c.expect("AUTHENTICATE +")
	c.send("AUTHENTICATE " + base64.StdEncoding.EncodeToString([]byte(account+"\x00"+account+"\x00"+password)))
	c.expect(" 903 ")
	c.sync()
}

func TestMARKREAD(t *testing.T) {
	s := testServer(t)
	s.ircv3.accounts.Register(&Account{Name: "alice", Password: "pw"})
	phone := register(t, s, "alice", "draft/read-marker", "sasl")
	laptop := register(t, s, "alice2", "draft/read-marker", "sasl")
	login(t, phone, "alice", "pw")
	login(t, laptop, "alice", "pw")
	stranger := register(t, s, "eve", "draft/read-marker")

	// Marker before 366 on JOIN, * when unknown.
	phone.send("JOIN #m")
	lines := phone.until(" 366 alice #m ")
	if !containsLine(lines, "MARKREAD #m *") {
		t.Errorf("JOIN burst lacks MARKREAD *: %v", lines)
	}

	phone.send("MARKREAD #m timestamp=2025-01-04T14:33:26.123Z")
	want := "MARKREAD #m timestamp=2025-01-04T14:33:26.123Z"
	phone.expect(want)
	laptop.expect(want) // the account's other connection
	if got := stranger.sync(); containsLine(got, "MARKREAD") {
		t.Errorf("a read marker leaked to another user: %v", got)
	}

	// An older value is refused with the stored one.
	got := laptop.run("MARKREAD #m timestamp=2024-01-01T00:00:00.000Z")
	if !containsLine(got, want) {
		t.Errorf("older set: %v", got)
	}
	if got := laptop.run("MARKREAD #m"); !containsLine(got, want) {
		t.Errorf("get: %v", got)
	}
	if got := stranger.run("MARKREAD #m"); !containsLine(got, "MARKREAD #m *") {
		t.Errorf("eve sees alice's marker: %v", got)
	}

	for _, bad := range []string{"MARKREAD", "MARKREAD #m nonsense", "MARKREAD #m timestamp=yesterday"} {
		if got := phone.run(bad); !containsLine(got, "FAIL MARKREAD ") {
			t.Errorf("%q: %v", bad, got)
		}
	}
	if got := phone.run("MARKREAD #m timestamp=2999-01-01T00:00:00.000Z"); containsLine(got, "2999") {
		t.Errorf("a future marker was kept: %v", got)
	}
}
