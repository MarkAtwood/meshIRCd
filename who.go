package main

// WHO (Modern "WHO message") and WHOX (ircv3-whox).

import (
	"fmt"
	"strings"
	"time"
)

const (
	RPL_WHOSPCRPL = "354"
	maxWhoRows    = 500 // a mask matching more is cut short
)

type whoRow struct {
	client  *Client     // a local user, or nil for a federated one
	remote  *RemoteUser // a federated user, on another server
	channel string // "*" when the row is not for a channel
	modes   string // the member's channel modes
}

// evWhoRows lists a channel's members for WHO, on the channel's goroutine.
// A secret channel lists nothing to a non-member, and a non-member does not
// see invisible members.
type evWhoRows struct {
	asker *Client
	reply chan []whoRow
}

func (ev evWhoRows) handle(ch *Channel) {
	inside := ch.isMember(ev.asker) || ev.asker.hasMode('o')
	if ch.modes['s'] && !inside {
		ev.reply <- nil
		return
	}
	rows := make([]whoRow, 0, len(ch.members))
	for m, modes := range ch.members {
		if !inside && m.hasMode('i') {
			continue
		}
		rows = append(rows, whoRow{client: m, channel: ch.Name(), modes: modes})
	}
	for _, ru := range ch.remoteMembers {
		rows = append(rows, whoRow{remote: ru, channel: ch.Name()})
	}
	ev.reply <- rows
}

// sharesChannel reports whether a and b have a channel in common.
func sharesChannel(a, b *Client) bool {
	a.mu.RLock()
	names := make([]string, 0, len(a.channels))
	for n := range a.channels {
		names = append(names, n)
	}
	a.mu.RUnlock()
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, n := range names {
		if _, ok := b.channels[n]; ok {
			return true
		}
	}
	return false
}

func (s *Server) handleWHO(c *Client, msg *Message) {
	mask := "*"
	if len(msg.Params) > 0 && msg.Params[0] != "" {
		mask = msg.Params[0]
	}
	opersOnly := false
	var fields, token string
	if len(msg.Params) > 1 {
		opt := msg.Params[1]
		if i := strings.IndexByte(opt, '%'); i >= 0 {
			fields = opt[i+1:]
			if f, t, ok := strings.Cut(fields, ","); ok {
				fields, token = f, t
			}
			opt = opt[:i]
		}
		opersOnly = strings.ContainsRune(opt, 'o')
	}

	var rows []whoRow
	switch {
	case isValidChannel(mask):
		if ch := s.getChannel(mask); ch != nil {
			reply := make(chan []whoRow, 1)
			if ch.sendChanEventWithTimeout(evWhoRows{asker: c, reply: reply}, 2*time.Second) {
				select {
				case rows = <-reply:
				case <-time.After(2 * time.Second):
				}
			}
		}
	default:
		if exact := s.getClient(mask); exact != nil {
			rows = []whoRow{{client: exact, channel: "*"}}
			break
		}
		s.mu.RLock()
		all := make([]*Client, 0, len(s.clients))
		for _, cl := range s.clients {
			all = append(all, cl)
		}
		s.mu.RUnlock()
		for _, cl := range all {
			if len(rows) >= maxWhoRows {
				break
			}
			if !cl.registered {
				continue
			}
			if cl != c && cl.hasMode('i') && !c.hasMode('o') && !sharesChannel(c, cl) {
				continue
			}
			if mask == "*" || mask == "0" || whoMatches(cl, mask) {
				rows = append(rows, whoRow{client: cl, channel: "*"})
			}
		}
	}

	multi := c.hasCap("multi-prefix")
	for _, r := range rows {
		if r.remote != nil {
			ru := r.remote
			if opersOnly {
				continue
			}
			if fields != "" {
				c.SendNumeric(RPL_WHOSPCRPL, s.whoxRemote(r, fields, token))
			} else {
				c.SendNumeric(RPL_WHOREPLY, fmt.Sprintf("%s %s %s %s %s H :1 %s",
					r.channel, ru.Ident, ru.Host, ru.Server, ru.Nick, ru.Realname))
			}
			continue
		}
		if opersOnly && !r.client.hasMode('o') {
			continue
		}
		if fields != "" {
			c.SendNumeric(RPL_WHOSPCRPL, s.whoxFields(r, fields, token, multi))
			continue
		}
		u := r.client
		c.SendNumeric(RPL_WHOREPLY, fmt.Sprintf("%s %s %s %s %s %s :0 %s",
			r.channel, u.user, u.Host(), s.name, u.Nick(), whoFlags(r, multi), u.Realname()))
	}
	c.SendNumeric(RPL_ENDOFWHO, fmt.Sprintf("%s :End of WHO list", mask))
}

// whoMatches applies a WHO mask to a user's nick, user, host, realname,
// server and nick!user@host.
func whoMatches(u *Client, mask string) bool {
	for _, v := range []string{u.Nick(), u.user, u.Host(), u.Realname(), u.server.name, u.Prefix()} {
		if matchMask(v, mask) {
			return true
		}
	}
	return false
}

// whoFlags is H or G, * for an operator, the bot mode, then the channel prefix.
func whoFlags(r whoRow, multi bool) string {
	f := "H"
	if r.client.Away() != "" {
		f = "G"
	}
	if r.client.hasMode('o') {
		f += "*"
	}
	if r.client.isBot() {
		f += string(botMode)
	}
	return f + memberPrefix(r.modes, multi)
}

// whoxFields renders a 354 with exactly the requested fields, in the spec's
// order: t c u i h s n f d l a o r.
func (s *Server) whoxFields(r whoRow, fields, token string, multi bool) string {
	u := r.client
	has := func(f byte) bool { return strings.IndexByte(fields, f) >= 0 }
	var out []string
	if has('t') {
		if token == "" {
			token = "0"
		}
		out = append(out, token)
	}
	if has('c') {
		out = append(out, r.channel)
	}
	if has('u') {
		out = append(out, u.user)
	}
	if has('i') {
		out = append(out, "255.255.255.255") // hosts are cloaked; no IP is disclosed
	}
	if has('h') {
		out = append(out, u.Host())
	}
	if has('s') {
		out = append(out, s.name)
	}
	if has('n') {
		out = append(out, u.Nick())
	}
	if has('f') {
		out = append(out, whoFlags(r, multi))
	}
	if has('d') {
		out = append(out, "0")
	}
	if has('l') {
		u.mu.RLock()
		idle := int(time.Since(u.lastActive).Seconds())
		u.mu.RUnlock()
		out = append(out, fmt.Sprint(idle))
	}
	if has('a') {
		acct := u.Account()
		if acct == "" {
			acct = "0"
		}
		out = append(out, acct)
	}
	if has('o') {
		out = append(out, "n/a")
	}
	if has('r') {
		out = append(out, ":"+u.Realname())
	}
	return strings.Join(out, " ")
}

// whoxRemote renders a 354 for a federated user, in the same field order.
func (s *Server) whoxRemote(r whoRow, fields, token string) string {
	ru := r.remote
	has := func(f byte) bool { return strings.IndexByte(fields, f) >= 0 }
	var out []string
	add := func(f byte, v string) {
		if has(f) {
			out = append(out, v)
		}
	}
	if token == "" {
		token = "0"
	}
	add('t', token)
	add('c', r.channel)
	add('u', ru.Ident)
	add('i', "255.255.255.255")
	add('h', ru.Host)
	add('s', ru.Server)
	add('n', ru.Nick)
	add('f', "H")
	add('d', "1")
	add('l', "0")
	add('a', "0")
	add('o', "n/a")
	add('r', ":"+ru.Realname)
	return strings.Join(out, " ")
}
