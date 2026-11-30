package main

import (
	"bufio"
	"strings"
	"testing"
)

func TestISupportTokens(t *testing.T) {
	s := testServer(t)
	c := connect(t, s)
	c.send("NICK a")
	c.send("USER a 0 * :a")
	var all []string
	for {
		l := c.expect(" ")
		if strings.Contains(l, " 005 ") {
			if n := len(strings.Fields(strings.SplitN(l, " :", 2)[0])) - 3; n > 13 {
				t.Errorf("005 line carries %d tokens: %q", n, l)
			}
			all = append(all, l)
		}
		if strings.Contains(l, " 251 ") || strings.Contains(l, " 422 ") || strings.Contains(l, " 375 ") {
			break
		}
	}
	joined := strings.Join(all, " ")
	for _, tok := range []string{"MSGREFTYPES=timestamp,msgid", "LINELEN=512", "TARGMAX=PRIVMSG:4,", "CHATHISTORY=500", "NETWORK=TestNet"} {
		if !strings.Contains(joined, tok) {
			t.Errorf("005 lacks %s: %s", tok, joined)
		}
	}
}

func TestReadIRCLine(t *testing.T) {
	long := strings.Repeat("x", 600)
	tags := "@+a=" + strings.Repeat("y", 3000) + " "
	cases := []struct {
		in      string
		want    string
		tooLong bool
	}{
		{"PING a\r\n", "PING a", false},
		{"PING a\n", "PING a", false},
		{"PRIVMSG #c :" + long + "\r\n", "", true},
		{tags + "PRIVMSG #c :hi\r\n", strings.TrimSuffix(tags+"PRIVMSG #c :hi", ""), false},
		{"@+a=" + strings.Repeat("y", 5000) + " PING x\r\n", "", true},
	}
	for i, tc := range cases {
		r := bufio.NewReaderSize(strings.NewReader(tc.in+"PING next\r\n"), maxClientTagsLen+maxLineLen)
		got, tooLong, err := readIRCLine(r)
		if err != nil || got != tc.want || tooLong != tc.tooLong {
			t.Errorf("case %d: got (%.40q, %v, %v), want (%.40q, %v)", i, got, tooLong, err, tc.want, tc.tooLong)
		}
		// The next line is intact either way.
		if next, _, _ := readIRCLine(r); next != "PING next" {
			t.Errorf("case %d: following line %q", i, next)
		}
	}
}

func TestOverlongLineGets417AndConnectionSurvives(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice")
	a.send("PRIVMSG #x :" + strings.Repeat("z", 700))
	a.expect(" 417 ")
	a.sync()
}
