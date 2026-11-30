package main

import (
	"fmt"
	"strings"
	"time"
)

// sourceURL is where the server's source is, for CTCP SOURCE.
const sourceURL = "https://github.com/MarkAtwood/meshIRCd"

// ctcpServerVerbs are the CTCP queries the server answers when addressed by
// its own name (draft-oakley-irc-ctcp-02).
var ctcpServerVerbs = []string{"CLIENTINFO", "PING", "SOURCE", "TIME", "VERSION"}

// answerServerCTCP handles a PRIVMSG to the server's name. A CTCP query is
// answered with a NOTICE; an unknown query, and anything that is not CTCP,
// is ignored, as the draft's section 4 asks.
func (s *Server) answerServerCTCP(c *Client, text string) {
	if !strings.HasPrefix(text, "\x01") {
		return
	}
	body := strings.TrimSuffix(text[1:], "\x01")
	verb, arg, _ := strings.Cut(body, " ")
	var reply string
	switch strings.ToUpper(verb) {
	case "VERSION":
		reply = fmt.Sprintf("VERSION meshIRCd %s", serverVersion)
	case "SOURCE":
		reply = "SOURCE " + sourceURL
	case "TIME":
		reply = "TIME " + time.Now().UTC().Format(time.RFC3339)
	case "PING":
		reply = "PING " + arg
	case "CLIENTINFO":
		reply = "CLIENTINFO " + strings.Join(ctcpServerVerbs, " ")
	default:
		return
	}
	c.Send(fmt.Sprintf(":%s NOTICE %s :\x01%s\x01", s.name, c.Nick(), strings.TrimRight(reply, " ")))
}
