package main

// draft/channel-rename (ircv3-channel-rename).

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	renameCooldown = time.Minute // between renames of one channel
	renameRedirect = time.Hour   // how long JOIN to the old name is redirected
)

// renames remembers recent renames, old lowercase name -> new name.
type renames struct {
	mu sync.Mutex
	to map[string]renamed
}

type renamed struct {
	name string
	at   time.Time
}

func (r *renames) note(old, newName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.to == nil {
		r.to = map[string]renamed{}
	}
	r.to[strings.ToLower(old)] = renamed{newName, time.Now()}
}

// lookup returns where old went, if it was renamed recently.
func (r *renames) lookup(old string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.to[strings.ToLower(old)]
	if !ok || time.Since(e.at) > renameRedirect {
		return "", false
	}
	return e.name, true
}

type evRename struct {
	client  *Client
	newName string
	reason  string
}

func (s *Server) handleRENAME(c *Client, msg *Message) {
	if len(msg.Params) < 2 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "RENAME :Not enough parameters")
		return
	}
	old, newName := msg.Params[0], msg.Params[1]
	reason := ""
	if len(msg.Params) > 2 {
		reason = msg.Params[len(msg.Params)-1]
	}
	ch := s.getChannel(old)
	if ch == nil {
		c.SendNumeric(ERR_NOSUCHCHANNEL, fmt.Sprintf("%s :No such channel", old))
		return
	}
	if !isValidChannel(newName) || newName[0] != old[0] {
		c.sendFail("RENAME", "CANNOT_RENAME", "That is not a channel name of the same kind", old, sanitizeParam(newName))
		return
	}
	ch.trySendChanEvent(evRename{client: c, newName: newName, reason: reason})
}

func (ev evRename) handle(ch *Channel) {
	c, s := ev.client, ch.server
	old := ch.Name()
	if !ch.isMember(c) {
		c.SendNumeric(ERR_NOTONCHANNEL, fmt.Sprintf("%s :You're not on that channel", old))
		return
	}
	if !ch.isOp(c) {
		c.SendNumeric(ERR_CHANOPRIVSNEEDED, fmt.Sprintf("%s :You're not channel operator", old))
		return
	}
	if len(ch.remoteMembers) > 0 {
		// Federation peers know the channel by name; renaming it here alone
		// would split it.
		c.sendFail("RENAME", "CANNOT_RENAME", "A channel with members on other servers cannot be renamed", old, ev.newName)
		return
	}
	if time.Since(ch.renamedAt) < renameCooldown {
		c.sendFail("RENAME", "CANNOT_RENAME", "This channel was renamed a moment ago; try again in a minute", old, ev.newName)
		return
	}
	caseOnly := strings.EqualFold(old, ev.newName)

	// Take the new name in the server's index, atomically.
	s.mu.Lock()
	if !caseOnly {
		if _, taken := s.channels[strings.ToLower(ev.newName)]; taken {
			s.mu.Unlock()
			c.sendFail("RENAME", "CHANNEL_NAME_IN_USE", "The channel name is already taken", old, ev.newName)
			return
		}
	}
	delete(s.channels, strings.ToLower(old))
	newName := ev.newName
	ch.nameP.Store(&newName)
	s.channels[strings.ToLower(newName)] = ch
	s.mu.Unlock()
	ch.renamedAt = time.Now()

	for m := range ch.members {
		m.mu.Lock()
		delete(m.channels, strings.ToLower(old))
		m.channels[strings.ToLower(newName)] = ch
		m.mu.Unlock()
	}
	s.history.RenameChannel(old, newName)
	s.chanMeta.rename(old, newName)
	s.readMarkers.rename(old, newName)
	if !caseOnly {
		s.renamed.note(old, newName)
	}

	line := fmt.Sprintf(":%s RENAME %s %s :%s", c.Prefix(), old, newName, ev.reason)
	for m := range ch.members {
		if m.hasCap("draft/channel-rename") {
			m.Send(line)
			continue
		}
		if caseOnly {
			continue // the fallback is not for a change of case
		}
		// Fallback: PART the old name, then everything a JOIN of the new one sends.
		part := fmt.Sprintf(":%s PART %s", m.Prefix(), old)
		if ev.reason != "" {
			part += " :" + ev.reason
		}
		m.Send(part)
		m.Send(fmt.Sprintf(":%s JOIN %s", m.Prefix(), newName))
		if ch.topic != "" {
			m.SendNumeric(RPL_TOPIC, fmt.Sprintf("%s :%s", newName, ch.topic))
			m.SendNumeric(RPL_TOPICWHOTIME, fmt.Sprintf("%s %s %d", newName, ch.topicWho, ch.topicTime.Unix()))
		}
		evNames{client: m}.handle(ch)
	}
	ch.recordEvent(line)
	s.snotice(fmt.Sprintf("%s renamed %s to %s", c.Nick(), old, newName))
}

// RenameChannel moves a channel's history to its new name.
func (s *ChatHistoryStore) RenameChannel(old, newName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	buf := s.channels[strings.ToLower(old)]
	if buf == nil {
		return
	}
	delete(s.channels, strings.ToLower(old))
	for i := 0; i < buf.size; i++ {
		m := &buf.messages[i]
		if strings.EqualFold(m.Target, old) {
			m.Target = newName
		}
		if f, rest, ok := strings.Cut(m.Params, " "); ok && strings.EqualFold(f, old) {
			m.Params = newName + " " + rest
		} else if strings.EqualFold(m.Params, old) {
			m.Params = newName
		}
	}
	s.channels[strings.ToLower(newName)] = buf
}

func (m *ChannelMetadata) rename(old, newName string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if k, ok := m.keys[strings.ToLower(old)]; ok {
		delete(m.keys, strings.ToLower(old))
		m.keys[strings.ToLower(newName)] = k
	}
}

func (r *ReadMarkers) rename(old, newName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, targets := range r.markers {
		if t, ok := targets[strings.ToLower(old)]; ok {
			delete(targets, strings.ToLower(old))
			targets[strings.ToLower(newName)] = t
		}
	}
}
