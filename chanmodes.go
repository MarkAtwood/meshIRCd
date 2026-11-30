package main

// Channel list modes and the flag modes beyond RFC 2811's (bead ircd-a9au.38).
//
//	b  ban            e  ban exception     I  invite exception    q  quiet
//	C  no CTCP but ACTION    c  colours and formatting stripped
//	R  only logged-in users may join    M  only logged-in or voiced users speak
//	T  no NOTICE to the channel
//
// Every list entry is a nick!user@host mask or an extban: ~a:<account mask>
// (a logged-in account), or ~a alone (any logged-in user).

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	RPL_QUIETLIST      = "728"
	RPL_ENDOFQUIETLIST = "729"
	ERR_BANLISTFULL    = "478"
	ERR_NEEDREGGEDNICK = "477"

	maxListEntries = 100
)

// listModes are the channel list modes, with the numerics that list them.
var listModes = map[rune]struct{ item, end, name string }{
	'b': {RPL_BANLIST, RPL_ENDOFBANLIST, "ban"},
	'e': {RPL_EXCEPTLIST, RPL_ENDOFEXCEPTLIST, "exception"},
	'I': {RPL_INVEXLIST, RPL_ENDOFINVEXLIST, "invite exception"},
	'q': {RPL_QUIETLIST, RPL_ENDOFQUIETLIST, "quiet"},
}

// flagModes are the parameterless channel modes.
var flagModes = map[rune]bool{'i': true, 'm': true, 'n': true, 'p': true, 's': true, 't': true,
	'C': true, 'c': true, 'R': true, 'M': true, 'T': true}

// list returns the entries of list mode m, creating its map.
func (ch *Channel) list(m rune) map[string]banEntry {
	if m == 'b' {
		return ch.bans
	}
	if ch.lists == nil {
		ch.lists = make(map[rune]map[string]banEntry)
	}
	l := ch.lists[m]
	if l == nil {
		l = make(map[string]banEntry)
		ch.lists[m] = l
	}
	return l
}

// entryMatches reports whether a list entry matches c.
func entryMatches(mask string, c *Client) bool {
	if strings.HasPrefix(mask, "~a") {
		acct := c.Account()
		if mask == "~a" {
			return acct != ""
		}
		if strings.HasPrefix(mask, "~a:") {
			return acct != "" && matchMask(acct, mask[3:])
		}
		return false
	}
	return matchMask(c.Prefix(), mask)
}

// inList reports whether any entry of list mode m matches c.
func (ch *Channel) inList(m rune, c *Client) bool {
	for _, e := range ch.list(m) {
		if entryMatches(e.mask, c) {
			return true
		}
	}
	return false
}

// isBanned is +b without a matching +e.
func (ch *Channel) isBanned(c *Client) bool { return ch.inList('b', c) && !ch.inList('e', c) }

// mayJoin applies +R, +i/+I and +b/+e; it reports the refusal, if any.
func (ch *Channel) mayJoin(c *Client) (numeric, why string, ok bool) {
	if ch.modes['R'] && c.Account() == "" {
		return ERR_NEEDREGGEDNICK, "Cannot join channel (+R) - you need to be logged in", false
	}
	if ch.isBanned(c) {
		return ERR_BANNEDFROMCHAN, "Cannot join channel (+b)", false
	}
	if ch.modes['i'] && !ch.invites[strings.ToLower(c.Nick())] && !ch.inList('I', c) {
		return ERR_INVITEONLYCHAN, "Cannot join channel (+i)", false
	}
	return "", "", true
}

// maySpeak applies +b, +q, +M, +C and +T to a message; voice and op exempt
// a member from bans, quiets and +M.
func (ch *Channel) maySpeak(c *Client, cmd, text string) (why string, ok bool) {
	if ch.isVoice(c) {
		return ch.contentAllowed(cmd, text)
	}
	if ch.isBanned(c) {
		return "Cannot send to channel (+b)", false
	}
	if ch.inList('q', c) && !ch.inList('e', c) {
		return "Cannot send to channel (+q)", false
	}
	if ch.modes['M'] && c.Account() == "" {
		return "Cannot send to channel (+M) - you need to be logged in", false
	}
	return ch.contentAllowed(cmd, text)
}

func (ch *Channel) contentAllowed(cmd, text string) (string, bool) {
	if ch.modes['T'] && cmd == "NOTICE" {
		return "Cannot send to channel (+T)", false
	}
	if ch.modes['C'] && strings.HasPrefix(text, "\x01") && !strings.HasPrefix(strings.ToUpper(text), "\x01ACTION") {
		return "Cannot send to channel (+C)", false
	}
	return "", true
}

// stripFormatting removes mIRC colour and formatting codes (+c).
func stripFormatting(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case 0x02, 0x0f, 0x11, 0x16, 0x1d, 0x1e, 0x1f:
		case 0x03: // ^C[fg[,bg]], one or two digits each
			j := i + 1
			for n := 0; n < 2 && j < len(s) && s[j] >= '0' && s[j] <= '9'; n++ {
				j++
			}
			if j > i+1 && j+1 < len(s) && s[j] == ',' && s[j+1] >= '0' && s[j+1] <= '9' {
				j += 2
				if j < len(s) && s[j] >= '0' && s[j] <= '9' {
					j++
				}
			}
			i = j - 1
		case 0x04: // ^D followed by a hex colour
			j := i + 1
			for n := 0; n < 6 && j < len(s) && strings.IndexByte("0123456789abcdefABCDEF", s[j]) >= 0; n++ {
				j++
			}
			i = j - 1
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// sendList answers a list mode query.
func (ch *Channel) sendList(c *Client, m rune) {
	lm := listModes[m]
	entries := make([]banEntry, 0, len(ch.list(m)))
	for _, e := range ch.list(m) {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].when.Before(entries[j].when) })
	for _, e := range entries {
		if m == 'q' {
			c.SendNumeric(lm.item, fmt.Sprintf("%s q %s %s %d", ch.Name(), e.mask, e.who, e.when.Unix()))
		} else {
			c.SendNumeric(lm.item, fmt.Sprintf("%s %s %s %d", ch.Name(), e.mask, e.who, e.when.Unix()))
		}
	}
	c.SendNumeric(lm.end, fmt.Sprintf("%s :End of channel %s list", ch.Name(), lm.name))
}

// editList adds or removes a mask; it reports whether anything changed.
func (ch *Channel) editList(c *Client, m rune, mask string, add bool) bool {
	l := ch.list(m)
	key := strings.ToLower(mask)
	if add {
		if _, ok := l[key]; ok {
			return false
		}
		if len(l) >= maxListEntries {
			c.SendNumeric(ERR_BANLISTFULL, fmt.Sprintf("%s %s :Channel %s list is full", ch.Name(), mask, listModes[m].name))
			return false
		}
		l[key] = banEntry{mask: mask, who: c.Prefix(), when: time.Now()}
		return true
	}
	if _, ok := l[key]; !ok {
		return false
	}
	delete(l, key)
	return true
}
