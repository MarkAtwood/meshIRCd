package main

import (
	"strings"
	"testing"
)

func TestSTS(t *testing.T) {
	s := testServer(t)
	s.stsDuration = 2592000
	c := connect(t, s)
	if ls := c.capLS(); !strings.Contains(ls, " sts=duration=2592000 ") {
		t.Errorf("LS: %s", ls)
	}
	c.send("CAP REQ :sts")
	c.expect(" NAK :sts")

	// A Tor connection is never offered sts.
	if _, offered := s.offeredCaps(&Client{noDCC: true})["sts"]; offered {
		t.Error("sts offered over Tor")
	}
	s.stsDuration = -1
	if _, offered := s.offeredCaps(&Client{})["sts"]; offered {
		t.Error("sts offered with -sts-duration=-1")
	}
}
