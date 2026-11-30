package main

// chghost (ircv3-chghost) and account cloaks: a logged-in user's host
// becomes <account>.users.<server>, unless --account-cloak=false.

import (
	"fmt"
	"strings"
	"time"
)

const RPL_VISIBLEHOST = "396"

// accountCloak is the host a logged-in user is shown with.
func (s *Server) accountCloak(account string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(account) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String() + ".users." + s.name
}

// setHost changes c's host and tells everyone who can see it: CHGHOST to
// those with chghost (and extended-monitor watchers), and to the rest a
// QUIT and a JOIN in each shared channel, with any status restored.
func (s *Server) setHost(c *Client, host string) {
	c.mu.Lock()
	old := c.hostname
	if old == host {
		c.mu.Unlock()
		return
	}
	oldPrefix := fmt.Sprintf("%s!%s@%s", c.nick, c.user, old)
	c.hostname = host
	c.mu.Unlock()

	if c.registered {
		c.SendNumeric(RPL_VISIBLEHOST, fmt.Sprintf("%s :is now your displayed host", host))
	}
	line := fmt.Sprintf(":%s CHGHOST %s %s", oldPrefix, c.user, host)
	if c.hasCap("chghost") {
		c.Send(line)
	}
	s.notifyCommon(c, "chghost", line, false)

	newPrefix := c.Prefix()
	for _, m := range s.commonMembers(c) {
		if m.hasCap("chghost") {
			continue
		}
		m.Send(fmt.Sprintf(":%s QUIT :Changing hostname", oldPrefix))
		for _, ch := range sharedChannelList(c, m) {
			m.Send(fmt.Sprintf(":%s JOIN %s", newPrefix, ch.Name()))
			if modes := s.memberModes(ch, c); modes != "" {
				args := strings.Repeat(" "+c.Nick(), len(modes))
				m.Send(fmt.Sprintf(":%s MODE %s +%s%s", s.name, ch.Name(), modes, args))
			}
		}
	}
}

// sharedChannelList returns the channels a and b are both in.
func sharedChannelList(a, b *Client) []*Channel {
	a.mu.RLock()
	mine := make(map[string]*Channel, len(a.channels))
	for k, ch := range a.channels {
		mine[k] = ch
	}
	a.mu.RUnlock()
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []*Channel
	for k := range b.channels {
		if ch, ok := mine[k]; ok {
			out = append(out, ch)
		}
	}
	return out
}

// memberModes returns c's status modes (o, v) in ch.
func (s *Server) memberModes(ch *Channel, c *Client) string {
	reply := make(chan string, 1)
	if !ch.sendChanEventWithTimeout(evMemberModes{target: c, reply: reply}, time.Second) {
		return ""
	}
	select {
	case m := <-reply:
		return strings.TrimPrefix(m, "=")
	case <-time.After(time.Second):
		return ""
	}
}
