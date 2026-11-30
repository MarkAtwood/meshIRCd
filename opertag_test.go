package main

import (
	"strings"
	"testing"
)

func TestOperTag(t *testing.T) {
	s := testServer(t)
	o := register(t, s, "oper")
	w := register(t, s, "watch", "draft/oper-tag", "message-tags")
	plain := register(t, s, "plain", "message-tags")
	o.run("OPER oper operpass")
	for _, c := range []*testClient{o, w, plain} {
		c.join("#o")
	}
	o.send("PRIVMSG #o :from an oper")
	if l := w.expect("from an oper"); !strings.Contains(l, "draft/oper") {
		t.Errorf("no oper tag: %q", l)
	}
	if l := plain.expect("from an oper"); strings.Contains(l, "draft/oper") {
		t.Errorf("oper tag without the cap: %q", l)
	}
	o.send("TOPIC #o :oper topic")
	if l := w.expect("TOPIC #o"); !strings.HasPrefix(l, "@draft/oper") {
		t.Errorf("channel event from an oper untagged: %q", l)
	}
}

func TestExtendedISupportAndIcon(t *testing.T) {
	s := testServer(t)
	s.icon = "https://example.org/icon-{size}.png"
	c := connect(t, s)
	c.send("CAP LS 302")
	c.send("CAP REQ :draft/extended-isupport batch")
	c.expect(" ACK ")
	c.send("ISUPPORT")
	got := c.until("BATCH -")
	if !containsLine(got, "draft/isupport") || !containsLine(got, "draft/ICON=https://example.org/icon-{size}.png") {
		t.Errorf("pre-registration ISUPPORT: %v", got)
	}
	plain := register(t, s, "plain")
	if got := plain.run("ISUPPORT"); !containsLine(got, " 005 plain ") || containsLine(got, "BATCH") {
		t.Errorf("ISUPPORT without the cap: %v", got)
	}
}
