package main

// labeled-response (ircv3-labeled-response).
//
// While a labeled command is handled, the lines sent to its client are
// captured instead of written: lines from the server, lines bearing the
// client's own prefix (its echoes, its JOIN), and the contents of any batch
// opened meanwhile (a chathistory replay). Lines from other users pass
// through, since they are not the response. Before the window closes, every
// channel the command could have reached finishes its queued events, so
// replies sent from channel goroutines are inside it. Then the response is
// written: none is an ACK, one line carries the label, a response that is
// one batch carries it on the BATCH line, and anything else is wrapped in a
// labeled-response batch.
//
// A server line that merely happens to arrive during the window (a MONITOR
// notice, say) can be taken into the response. Clients treat the contents
// of a labeled-response batch as ordinary lines, so it is still handled.

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const maxLabelLen = 64

type labelCapture struct {
	mu      sync.Mutex
	label   string
	self    string // ":" + the client's prefix
	server  string // ":" + the server name
	lines   []string
	batches map[string]bool // batch references opened during the window
}

// tagOf returns the value of tag in a raw line's tag section.
func tagOf(line, tag string) (string, bool) {
	if !strings.HasPrefix(line, "@") {
		return "", false
	}
	sp := strings.IndexByte(line, ' ')
	if sp < 0 {
		return "", false
	}
	for _, t := range strings.Split(line[1:sp], ";") {
		k, v, _ := strings.Cut(t, "=")
		if k == tag {
			return v, true
		}
	}
	return "", false
}

// sourceOf returns a line's ":prefix", after any tags.
func sourceOf(line string) string {
	if strings.HasPrefix(line, "@") {
		if sp := strings.IndexByte(line, ' '); sp >= 0 {
			line = line[sp+1:]
		}
	}
	if !strings.HasPrefix(line, ":") {
		return ""
	}
	src, _, _ := strings.Cut(line, " ")
	return src
}

// take reports whether line belongs to the response, and keeps it if so.
func (lc *labelCapture) take(line string) bool {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if ref, ok := tagOf(line, "batch"); ok && lc.batches[ref] {
		lc.lines = append(lc.lines, line)
		return true
	}
	src := sourceOf(line)
	if src != lc.server && !strings.EqualFold(src, lc.self) && src != "" {
		return false
	}
	// A BATCH opened by this response: its contents belong to it too.
	rest := line
	if strings.HasPrefix(rest, "@") {
		_, rest, _ = strings.Cut(rest, " ")
	}
	if f := strings.Fields(rest); len(f) >= 3 && f[1] == "BATCH" && strings.HasPrefix(f[2], "+") {
		lc.batches[f[2][1:]] = true
	}
	lc.lines = append(lc.lines, line)
	return true
}

// withTag adds key=value to a raw line's tags.
func withTag(line, key, value string) string {
	t := key + "=" + escapeTagValue(value)
	if strings.HasPrefix(line, "@") {
		return "@" + t + ";" + line[1:]
	}
	return "@" + t + " " + line
}

// labelable reports whether c can be given a labeled response.
func labelable(c *Client, tags map[string]string) (string, bool) {
	label, ok := tags["label"]
	if !ok || label == "" || len(label) > maxLabelLen {
		return "", false
	}
	return label, c.hasCap("labeled-response") && c.hasCap("batch")
}

// evBarrier is answered once the channel has handled every earlier event.
type evBarrier struct{ done chan struct{} }

func (ev evBarrier) handle(*Channel) { close(ev.done) }

// settle waits until each channel c is in, and each named in msg, has
// handled what was queued, so their replies to c have been sent.
func (s *Server) settle(c *Client, msg *Message) {
	seen := map[*Channel]bool{}
	var chans []*Channel
	add := func(ch *Channel) {
		if ch != nil && !seen[ch] {
			seen[ch] = true
			chans = append(chans, ch)
		}
	}
	for _, p := range msg.Params {
		for _, name := range strings.Split(p, ",") {
			if isValidChannel(name) {
				add(s.getChannel(name))
			}
		}
	}
	c.mu.RLock()
	for _, ch := range c.channels {
		add(ch)
	}
	c.mu.RUnlock()
	for _, ch := range chans {
		done := make(chan struct{})
		if ch.sendChanEventWithTimeout(evBarrier{done: done}, time.Second) {
			select {
			case <-done:
			case <-time.After(time.Second):
			}
		}
	}
}

// handleLabeled runs handle for a labeled command and writes its response.
func (s *Server) handleLabeled(c *Client, msg *Message, label string, handle func()) {
	lc := &labelCapture{label: label, self: ":" + c.Prefix(), server: ":" + s.name, batches: map[string]bool{}}
	c.capture.Store(lc)
	handle()
	s.settle(c, msg)
	c.capture.Store(nil)

	lc.mu.Lock()
	lines := lc.lines
	lc.mu.Unlock()
	switch {
	case len(lines) == 0:
		c.Send(fmt.Sprintf("@label=%s :%s ACK", escapeTagValue(label), s.name))
	case len(lines) == 1:
		c.Send(withTag(lines[0], "label", label))
	case isOneBatch(lines):
		c.Send(withTag(lines[0], "label", label))
		for _, l := range lines[1:] {
			c.Send(l)
		}
	default:
		id := fmt.Sprintf("lr%d", time.Now().UnixNano())
		c.Send(fmt.Sprintf("@label=%s :%s BATCH +%s labeled-response", escapeTagValue(label), s.name, id))
		for _, l := range lines {
			if _, inner := tagOf(l, "batch"); inner {
				c.Send(l) // already inside a batch of this response
			} else {
				c.Send(withTag(l, "batch", id))
			}
		}
		c.Send(fmt.Sprintf(":%s BATCH -%s", s.name, id))
	}
}

// isOneBatch reports whether lines are exactly one batch, opened first and
// closed last.
func isOneBatch(lines []string) bool {
	first, last := lines[0], lines[len(lines)-1]
	if _, tagged := tagOf(first, "batch"); tagged {
		return false
	}
	f := strings.Fields(first)
	l := strings.Fields(last)
	if strings.HasPrefix(first, "@") {
		f = f[1:]
	}
	if len(f) < 3 || len(l) < 3 || f[1] != "BATCH" || l[1] != "BATCH" || !strings.HasPrefix(f[2], "+") {
		return false
	}
	ref := f[2][1:]
	if l[2] != "-"+ref {
		return false
	}
	for _, mid := range lines[1 : len(lines)-1] {
		if _, ok := tagOf(mid, "batch"); !ok { // inside this batch or one nested in it
			return false
		}
	}
	return true
}
