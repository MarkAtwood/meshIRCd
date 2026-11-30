package main

// LIST with ELIST filters (draft-hardy-irc-isupport, Modern "LIST message"),
// and NAMES across channels.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxNamesChannels = 100 // NAMES with no channel lists at most this many

// listRow is what LIST needs from a channel, read on its goroutine.
type listRow struct {
	name      string
	users     int
	topic     string
	created   time.Time
	topicTime time.Time
	visible   bool // false: secret, and the asker is not in it
	private   bool // +p and the asker is not in it: listed without its topic
}

type evListRow struct {
	asker *Client
	reply chan listRow
}

func (ev evListRow) handle(ch *Channel) {
	inside := ch.isMember(ev.asker) || ev.asker.hasMode('o')
	ev.reply <- listRow{
		name:      ch.Name(),
		users:     len(ch.members) + len(ch.remoteMembers),
		topic:     ch.topic,
		created:   ch.created,
		topicTime: ch.topicTime,
		visible:   inside || !ch.modes['s'],
		private:   !inside && ch.modes['p'],
	}
}

func (s *Server) allChannels() []*Channel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Channel, 0, len(s.channels))
	for _, ch := range s.channels {
		out = append(out, ch)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

func (s *Server) listRowOf(ch *Channel, asker *Client) (listRow, bool) {
	reply := make(chan listRow, 1)
	if !ch.sendChanEventWithTimeout(evListRow{asker: asker, reply: reply}, 2*time.Second) {
		return listRow{}, false
	}
	select {
	case r := <-reply:
		return r, true
	case <-time.After(2 * time.Second):
		return listRow{}, false
	}
}

// listFilter is one ELIST condition.
type listFilter func(listRow, time.Time) bool

// parseListFilters reads LIST's first parameter: channel names, masks
// (M), !masks (N), >n and <n user counts (U), C>m and C<m creation ages in
// minutes (C), T>m and T<m topic ages in minutes (T). names are the plain
// channel names given, which select exactly those channels.
func parseListFilters(param string) (filters []listFilter, names []string) {
	for _, term := range strings.Split(param, ",") {
		switch {
		case term == "":
		case strings.HasPrefix(term, ">") || strings.HasPrefix(term, "<"):
			if n, err := strconv.Atoi(term[1:]); err == nil {
				gt := term[0] == '>'
				filters = append(filters, func(r listRow, _ time.Time) bool {
					if gt {
						return r.users > n
					}
					return r.users < n
				})
			}
		case len(term) > 2 && (term[0] == 'C' || term[0] == 'T') && (term[1] == '>' || term[1] == '<'):
			if m, err := strconv.Atoi(term[2:]); err == nil {
				topic, older := term[0] == 'T', term[1] == '>'
				filters = append(filters, func(r listRow, now time.Time) bool {
					at := r.created
					if topic {
						if r.topicTime.IsZero() {
							return false
						}
						at = r.topicTime
					}
					age := now.Sub(at)
					if older {
						return age > time.Duration(m)*time.Minute
					}
					return age < time.Duration(m)*time.Minute
				})
			}
		case strings.HasPrefix(term, "!"):
			mask := term[1:]
			filters = append(filters, func(r listRow, _ time.Time) bool { return !matchMask(r.name, mask) })
		case strings.ContainsAny(term, "*?"):
			mask := term
			filters = append(filters, func(r listRow, _ time.Time) bool { return matchMask(r.name, mask) })
		default:
			names = append(names, term)
		}
	}
	return filters, names
}

func (s *Server) handleLIST(c *Client, msg *Message) {
	var filters []listFilter
	var names []string
	if len(msg.Params) > 0 {
		filters, names = parseListFilters(msg.Params[0])
	}
	var chans []*Channel
	if len(names) > 0 {
		for _, n := range names {
			if ch := s.getChannel(n); ch != nil {
				chans = append(chans, ch)
			}
		}
	} else {
		chans = s.allChannels()
	}

	c.SendNumeric(RPL_LISTSTART, "Channel :Users  Name")
	now := time.Now()
next:
	for _, ch := range chans {
		r, ok := s.listRowOf(ch, c)
		if !ok || !r.visible {
			continue
		}
		for _, f := range filters {
			if !f(r, now) {
				continue next
			}
		}
		topic := r.topic
		if r.private {
			topic = ""
		}
		c.SendNumeric(RPL_LIST, fmt.Sprintf("%s %d :%s", r.name, r.users, topic))
	}
	c.SendNumeric(RPL_LISTEND, ":End of LIST")
}

// handleNAMES answers NAMES <channel>[,<channel>...], or with no parameter
// the channels visible to the asker.
func (s *Server) handleNAMES(c *Client, msg *Message) {
	if len(msg.Params) == 0 || msg.Params[0] == "" {
		n := 0
		for _, ch := range s.allChannels() {
			if n >= maxNamesChannels {
				break
			}
			if r, ok := s.listRowOf(ch, c); ok && r.visible {
				s.namesOf(ch, c)
				n++
			}
		}
		c.SendNumeric(RPL_ENDOFNAMES, "* :End of NAMES list")
		return
	}
	for _, name := range strings.Split(msg.Params[0], ",") {
		ch := s.getChannel(name)
		if ch == nil {
			c.SendNumeric(RPL_ENDOFNAMES, fmt.Sprintf("%s :End of NAMES list", name))
			continue
		}
		s.namesOf(ch, c)
	}
}

// namesOf sends ch's NAMES to c and waits for it, so replies keep their order.
func (s *Server) namesOf(ch *Channel, c *Client) {
	done := make(chan struct{})
	if !ch.sendChanEventWithTimeout(evNamesDone{evNames: evNames{client: c}, done: done}, 2*time.Second) {
		return
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

// evNamesDone is evNames that signals when it has been sent.
type evNamesDone struct {
	evNames
	done chan struct{}
}

func (ev evNamesDone) handle(ch *Channel) {
	ev.evNames.handle(ch)
	close(ev.done)
}
