package main

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	RPL_WHOWASUSER    = "314"
	RPL_ENDOFWHOWAS   = "369"
	ERR_WASNOSUCHNICK = "406"

	whowasCapacity = 1000 // entries kept, across all nicks
	whowasDefault  = 10   // entries per nick when no count is given
)

type whowasEntry struct {
	nick, user, host, realname, account string
	when                                time.Time
}

// Whowas is a bounded history of nicks that were given up, newest last.
type Whowas struct {
	mu      sync.Mutex
	entries []whowasEntry
	cap     int
}

func newWhowas(capacity int) *Whowas { return &Whowas{cap: capacity} }

// record notes that c held nick until now.
func (w *Whowas) record(c *Client, nick string) {
	e := whowasEntry{nick: nick, user: c.user, host: c.Host(), realname: c.Realname(), account: c.Account(), when: time.Now()}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.entries = append(w.entries, e)
	if len(w.entries) > w.cap {
		w.entries = w.entries[len(w.entries)-w.cap:]
	}
}

// lookup returns up to count entries for nick, newest first; count <= 0 is
// every entry.
func (w *Whowas) lookup(nick string, count int) []whowasEntry {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []whowasEntry
	for i := len(w.entries) - 1; i >= 0; i-- {
		if strings.EqualFold(w.entries[i].nick, nick) {
			out = append(out, w.entries[i])
			if count > 0 && len(out) == count {
				break
			}
		}
	}
	return out
}

// handleWHOWAS answers WHOWAS <nick>[,<nick>...] [<count>] (RFC 2812 3.6.3).
func (s *Server) handleWHOWAS(c *Client, msg *Message) {
	if len(msg.Params) == 0 || msg.Params[0] == "" {
		c.SendNumeric(ERR_NONICKNAMEGIVEN, ":No nickname given")
		return
	}
	count := whowasDefault
	if len(msg.Params) > 1 {
		if n, err := strconv.Atoi(msg.Params[1]); err == nil {
			count = n
		}
	}
	for _, nick := range strings.Split(msg.Params[0], ",") {
		if nick == "" {
			continue
		}
		entries := s.whowas.lookup(nick, count)
		if len(entries) == 0 {
			c.SendNumeric(ERR_WASNOSUCHNICK, fmt.Sprintf("%s :There was no such nickname", nick))
		}
		for _, e := range entries {
			c.SendNumeric(RPL_WHOWASUSER, fmt.Sprintf("%s %s %s * :%s", e.nick, e.user, e.host, e.realname))
			if e.account != "" {
				c.SendNumeric(RPL_WHOISACCOUNT, fmt.Sprintf("%s %s :was logged in as", e.nick, e.account))
			}
			c.SendNumeric(RPL_WHOISSERVER, fmt.Sprintf("%s %s :%s", e.nick, s.name, e.when.UTC().Format(time.RFC1123)))
		}
		c.SendNumeric(RPL_ENDOFWHOWAS, fmt.Sprintf("%s :End of WHOWAS", nick))
	}
}
