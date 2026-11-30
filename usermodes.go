package main

// User modes (bead ircd-a9au.44). What each one does:
//
//	i  invisible: hidden from WHO masks and NAMES of channels the asker is not in
//	w  receives WALLOPS
//	s  receives server notices (connects, exits); operators only
//	o  operator; set by OPER, a user may only drop it
//	r  logged in through a verified identity provider; set by the server
//	B  bot (ircv3-bot-mode)
//	R  only logged-in users may send this user private messages
//	g  caller-id: private messages only from users on the ACCEPT list
//	D  deaf: receives no channel messages
//	T  no CTCP from other users, except ACTION
//	I  WHOIS hides this user's channels from those who do not share them
//	Z  connected securely; set by the server on every connection here
//	x  host is cloaked; set by the server on every connection here

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	userModesMyInfo = "BDIRTZgiorswx" // for 004

	RPL_ACCEPTLIST   = "281"
	RPL_ENDOFACCEPT  = "282"
	ERR_ACCEPTFULL   = "456"
	ERR_ACCEPTEXIST  = "457"
	ERR_ACCEPTNOT    = "458"
	ERR_NONONREG     = "486"
	ERR_CANTSENDUSER = "531"
	RPL_WHOISSECURE  = "671"
	RPL_TARGUMODEG   = "716"
	RPL_TARGNOTIFY   = "717"
	RPL_UMODEGMSG    = "718"

	maxAcceptList        = 30
	callerIDNotifyPeriod = time.Minute
)

// userSettable are the modes a user may set and unset on themselves.
var userSettable = map[rune]bool{'i': true, 'w': true, 'B': true, 'R': true, 'g': true, 'D': true, 'T': true, 'I': true}

func (c *Client) hasMode(m rune) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.modes[m]
}

// modeString is c's modes, sorted, with a leading "+".
func (c *Client) modeString() string {
	c.mu.RLock()
	ms := make([]string, 0, len(c.modes))
	for m := range c.modes {
		ms = append(ms, string(m))
	}
	c.mu.RUnlock()
	sort.Strings(ms)
	return "+" + strings.Join(ms, "")
}

func (s *Server) handleUserMode(c *Client, msg *Message) {
	target := msg.Params[0]
	if !strings.EqualFold(target, c.Nick()) {
		c.SendNumeric(ERR_USERSDONTMATCH, ":Cannot change mode for other users")
		return
	}
	if len(msg.Params) == 1 {
		c.SendNumeric(RPL_UMODEIS, c.modeString())
		return
	}

	add := true
	var changes strings.Builder
	sign := byte(0)
	unknown := false
	c.mu.Lock()
	set := func(m rune, on bool) {
		if c.modes[m] == on {
			return
		}
		if on {
			c.modes[m] = true
		} else {
			delete(c.modes, m)
		}
		want := byte('-')
		if on {
			want = '+'
		}
		if sign != want {
			changes.WriteByte(want)
			sign = want
		}
		changes.WriteRune(m)
	}
	for _, m := range msg.Params[1] {
		switch {
		case m == '+':
			add = true
		case m == '-':
			add = false
		case userSettable[m]:
			set(m, add)
		case m == 's':
			if !add || c.modes['o'] {
				set(m, add)
			}
		case m == 'o' || m == 'r':
			if !add {
				set(m, false)
				if m == 'o' {
					delete(c.modes, 's') // server notices are an operator's
				}
			}
		case m == 'Z' || m == 'x':
			// fixed by the server
		default:
			unknown = true
		}
	}
	c.mu.Unlock()
	// Sent after unlocking: SendNumeric takes c.mu to read the nick.
	if unknown {
		c.SendNumeric(ERR_UMODEUNKNOWNFLAG, ":Unknown MODE flag")
	}
	if changes.Len() > 0 {
		c.SendFrom(c.Prefix(), "MODE", c.Nick(), changes.String())
	}
}

// grantConnectionModes sets the modes every connection here has.
func (c *Client) grantConnectionModes() {
	c.mu.Lock()
	// TLS, SSH or Tor: there is no cleartext listener. A WebIRC gateway's
	// user is secure only when the gateway says the user's leg is.
	if !c.webircInsecure {
		c.modes['Z'] = true
	}
	c.modes['x'] = true // every host is the server's cloak
	c.mu.Unlock()
}

// acceptList is a +g user's ACCEPT list, by connection so a later holder of
// an accepted nick is not let in.
type acceptList struct {
	mu       sync.Mutex
	accepted map[*Client]bool
	notified map[*Client]time.Time // when each blocked sender was last announced
}

func (c *Client) accepts(from *Client) bool {
	a := &c.accept
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.accepted[from]
}

// handleACCEPT is ACCEPT <nick>[,-<nick>...] or ACCEPT * to list.
func (s *Server) handleACCEPT(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "ACCEPT :Not enough parameters")
		return
	}
	a := &c.accept
	if msg.Params[0] == "*" {
		a.mu.Lock()
		var nicks []string
		for other := range a.accepted {
			nicks = append(nicks, other.Nick())
		}
		a.mu.Unlock()
		sort.Strings(nicks)
		if len(nicks) > 0 {
			c.SendNumeric(RPL_ACCEPTLIST, ":"+strings.Join(nicks, " "))
		}
		c.SendNumeric(RPL_ENDOFACCEPT, ":End of /ACCEPT list")
		return
	}
	for _, n := range strings.Split(msg.Params[0], ",") {
		remove := strings.HasPrefix(n, "-")
		n = strings.TrimPrefix(n, "-")
		if n == "" {
			continue
		}
		other := s.getClient(n)
		if other == nil {
			c.SendNumeric(ERR_NOSUCHNICK, fmt.Sprintf("%s :No such nick/channel", n))
			continue
		}
		a.mu.Lock()
		if a.accepted == nil {
			a.accepted = make(map[*Client]bool)
		}
		switch {
		case remove && !a.accepted[other]:
			a.mu.Unlock()
			c.SendNumeric(ERR_ACCEPTNOT, fmt.Sprintf("%s :is not on your accept list", other.Nick()))
		case remove:
			delete(a.accepted, other)
			a.mu.Unlock()
		case a.accepted[other]:
			a.mu.Unlock()
			c.SendNumeric(ERR_ACCEPTEXIST, fmt.Sprintf("%s :is already on your accept list", other.Nick()))
		case len(a.accepted) >= maxAcceptList:
			a.mu.Unlock()
			c.SendNumeric(ERR_ACCEPTFULL, ":Accept list is full")
		default:
			a.accepted[other] = true
			a.mu.Unlock()
		}
	}
}

// dmAllowed applies the recipient's +R, +T and +g to a private message,
// telling the sender why when it is refused. quiet is true for NOTICE and
// TAGMSG, which are never answered with an error.
func (s *Server) dmAllowed(c, tgt *Client, text string, quiet bool) bool {
	if c == tgt || c.hasMode('o') {
		return true
	}
	if tgt.hasMode('R') && c.Account() == "" {
		if !quiet {
			c.SendNumeric(ERR_NONONREG, fmt.Sprintf("%s :You must be logged in to message this user", tgt.Nick()))
		}
		return false
	}
	if tgt.hasMode('T') && strings.HasPrefix(text, "\x01") && !strings.HasPrefix(strings.ToUpper(text), "\x01ACTION") {
		if !quiet {
			c.SendNumeric(ERR_CANTSENDUSER, fmt.Sprintf("%s :This user does not accept CTCP", tgt.Nick()))
		}
		return false
	}
	if tgt.hasMode('g') && !tgt.accepts(c) {
		if quiet {
			return false
		}
		c.SendNumeric(RPL_TARGUMODEG, fmt.Sprintf("%s :is in +g mode (server-side ignore)", tgt.Nick()))
		a := &tgt.accept
		a.mu.Lock()
		if a.notified == nil {
			a.notified = make(map[*Client]time.Time)
		}
		due := time.Since(a.notified[c]) >= callerIDNotifyPeriod
		if due {
			a.notified[c] = time.Now()
		}
		a.mu.Unlock()
		if due {
			tgt.SendNumeric(RPL_UMODEGMSG, fmt.Sprintf("%s %s@%s :is messaging you, and you have user mode +g set. Use /ACCEPT +%s to allow.",
				c.Nick(), c.user, c.Host(), c.Nick()))
			c.SendNumeric(RPL_TARGNOTIFY, fmt.Sprintf("%s :has been informed that you messaged them.", tgt.Nick()))
		}
		return false
	}
	return true
}

// snotice sends a server notice to every operator with +s.
func (s *Server) snotice(text string) {
	s.mu.RLock()
	var opers []*Client
	for _, c := range s.clients {
		if c.hasMode('s') && c.hasMode('o') {
			opers = append(opers, c)
		}
	}
	s.mu.RUnlock()
	for _, o := range opers {
		o.Send(fmt.Sprintf(":%s NOTICE %s :*** Notice -- %s", s.name, o.Nick(), text))
	}
}
