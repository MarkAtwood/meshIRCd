package main

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// readMarkerOwner is whose read markers these are: an account, shared by
// all its connections, or one unauthenticated connection.
type readMarkerOwner struct {
	account string
	conn    *Client
}

func ownerOf(c *Client) readMarkerOwner {
	if a := c.Account(); a != "" {
		return readMarkerOwner{account: strings.ToLower(a)}
	}
	return readMarkerOwner{conn: c}
}

// ReadMarkers holds draft/read-marker timestamps. They are private to their
// owner and never shown to anyone else.
type ReadMarkers struct {
	mu      sync.Mutex
	markers map[readMarkerOwner]map[string]time.Time // owner -> lowercase target -> last read
}

func newReadMarkers() *ReadMarkers {
	return &ReadMarkers{markers: make(map[readMarkerOwner]map[string]time.Time)}
}

func (r *ReadMarkers) get(o readMarkerOwner, target string) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.markers[o][strings.ToLower(target)]
	return t, ok
}

// advance moves the marker to t if t is later, and returns the marker's
// value afterwards and whether it moved.
func (r *ReadMarkers) advance(o readMarkerOwner, target string, t time.Time) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.markers[o]
	if m == nil {
		m = make(map[string]time.Time)
		r.markers[o] = m
	}
	key := strings.ToLower(target)
	if cur, ok := m[key]; ok && !t.After(cur) {
		return cur, false
	}
	m[key] = t
	return t, true
}

// forget drops an unauthenticated connection's markers when it leaves.
func (r *ReadMarkers) forget(c *Client) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.markers, readMarkerOwner{conn: c})
}

const readMarkerLayout = "2006-01-02T15:04:05.000Z"

// markReadLine is the server MARKREAD for c's marker on target.
func (s *Server) markReadLine(c *Client, target string) string {
	if t, ok := s.readMarkers.get(ownerOf(c), target); ok {
		return fmt.Sprintf(":%s MARKREAD %s timestamp=%s", s.name, target, t.UTC().Format(readMarkerLayout))
	}
	return fmt.Sprintf(":%s MARKREAD %s *", s.name, target)
}

// clientsOfOwner returns every connection sharing c's read markers.
func (s *Server) clientsOfOwner(c *Client) []*Client {
	o := ownerOf(c)
	if o.conn != nil {
		return []*Client{c}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*Client
	for _, other := range s.clients {
		if strings.EqualFold(other.Account(), o.account) {
			out = append(out, other)
		}
	}
	return out
}

func (s *Server) handleMARKREAD(c *Client, msg *Message) {
	if !c.hasCap("draft/read-marker") {
		c.SendNumeric(ERR_UNKNOWNCOMMAND, "MARKREAD :Unknown command")
		return
	}
	if len(msg.Params) == 0 {
		c.sendFail("MARKREAD", "NEED_MORE_PARAMS", "Missing parameters")
		return
	}
	target := msg.Params[0]
	if strings.ContainsAny(target, ",*") || target == "" {
		c.sendFail("MARKREAD", "INVALID_PARAMS", "Invalid parameters", target)
		return
	}

	if len(msg.Params) == 1 {
		c.Send(s.markReadLine(c, target))
		return
	}

	raw := msg.Params[1]
	if !strings.HasPrefix(raw, "timestamp=") {
		c.sendFail("MARKREAD", "INVALID_PARAMS", "Invalid parameters", raw)
		return
	}
	t, err := time.Parse(time.RFC3339Nano, raw[len("timestamp="):])
	if err != nil {
		c.sendFail("MARKREAD", "INVALID_PARAMS", "Invalid parameters", raw)
		return
	}
	// A marker is never set in the future.
	if now := time.Now(); t.After(now) {
		t = now
	}
	if _, moved := s.readMarkers.advance(ownerOf(c), target, t); !moved {
		c.Send(s.markReadLine(c, target)) // the newer stored value
		return
	}
	line := s.markReadLine(c, target)
	s.webpush.pushTo(c.Account(), line, nil, "normal") // other devices clear what was read
	for _, other := range s.clientsOfOwner(c) {
		if other.hasCap("draft/read-marker") {
			other.Send(line)
		}
	}
}
