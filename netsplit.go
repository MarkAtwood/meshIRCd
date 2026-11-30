package main

// Netsplits and netjoins (ircv3-batch-netsplit) for federation peers.
//
// When a peer drops, its users leave every channel at once: each channel
// removes them on its own goroutine, and each local client is sent one QUIT
// per user it could see, in one netsplit batch when it negotiated batch.
// When a peer comes back, the JOINs it brings are held until its sync is
// processed (or netjoinWindow passes) and sent to each client as one
// netjoin batch.

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

const netjoinWindow = 5 * time.Second

// evRemoteSplit removes the members on a server from a channel and reports
// which local members could see which of them.
type evRemoteSplit struct {
	server string
	reply  chan map[*Client][]*RemoteUser
}

func (ev evRemoteSplit) handle(ch *Channel) {
	var gone []*RemoteUser
	for urn, ru := range ch.remoteMembers {
		if ru.Server == ev.server {
			gone = append(gone, ru)
			delete(ch.remoteMembers, urn)
		}
	}
	seen := map[*Client][]*RemoteUser{}
	if len(gone) > 0 {
		for m := range ch.members {
			seen[m] = gone
		}
	}
	ev.reply <- seen
}

// sendInBatch sends lines to c, inside a batch of kind when c negotiated
// batch, plainly otherwise.
func (s *Server) sendInBatch(c *Client, kind string, args string, lines []string) {
	if len(lines) == 0 {
		return
	}
	if !c.hasCap("batch") {
		for _, l := range lines {
			c.Send(l)
		}
		return
	}
	id := fmt.Sprintf("%s%d", kind, time.Now().UnixNano())
	c.Send(fmt.Sprintf(":%s BATCH +%s %s %s", s.name, id, kind, args))
	for _, l := range lines {
		c.Send("@batch=" + id + " " + l)
	}
	c.Send(fmt.Sprintf(":%s BATCH -%s", s.name, id))
}

// netsplit takes the users on server out of every channel and tells each
// local client about those it could see.
func (s *Server) netsplit(server string) {
	perClient := map[*Client]map[string]*RemoteUser{}
	for _, ch := range s.allChannels() {
		reply := make(chan map[*Client][]*RemoteUser, 1)
		if !ch.sendChanEventWithTimeout(evRemoteSplit{server: server, reply: reply}, 2*time.Second) {
			continue
		}
		select {
		case seen := <-reply:
			for c, users := range seen {
				if perClient[c] == nil {
					perClient[c] = map[string]*RemoteUser{}
				}
				for _, ru := range users {
					perClient[c][ru.URN] = ru // once per user, however many channels
				}
			}
		case <-time.After(2 * time.Second):
		}
	}
	reason := s.name + " " + server
	for c, users := range perClient {
		prefixes := make([]string, 0, len(users))
		for _, ru := range users {
			prefixes = append(prefixes, ru.Prefix())
		}
		sort.Strings(prefixes)
		lines := make([]string, len(prefixes))
		for i, p := range prefixes {
			lines[i] = fmt.Sprintf(":%s QUIT :%s", p, reason)
		}
		s.sendInBatch(c, "netsplit", s.name+" "+server, lines)
	}
}

// netjoins holds the JOINs a reconnecting peer brings, per peer.
type netjoins struct {
	mu    sync.Mutex
	peers map[string]*netjoinBuf
}

type netjoinBuf struct {
	lines map[*Client][]string
	timer *time.Timer
}

// open starts holding JOINs from server; flush sends them.
func (n *netjoins) open(s *Server, server string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.peers == nil {
		n.peers = map[string]*netjoinBuf{}
	}
	if _, ok := n.peers[server]; ok {
		return
	}
	n.peers[server] = &netjoinBuf{
		lines: map[*Client][]string{},
		timer: time.AfterFunc(netjoinWindow, func() { n.flush(s, server) }),
	}
}

// hold keeps a JOIN for c if server's netjoin is open; it reports whether.
func (n *netjoins) hold(server string, c *Client, line string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	b := n.peers[server]
	if b == nil {
		return false
	}
	b.lines[c] = append(b.lines[c], line)
	return true
}

func (n *netjoins) flush(s *Server, server string) {
	n.mu.Lock()
	b := n.peers[server]
	delete(n.peers, server)
	n.mu.Unlock()
	if b == nil {
		return
	}
	b.timer.Stop()
	for c, lines := range b.lines {
		s.sendInBatch(c, "netjoin", s.name+" "+server, lines)
	}
}
