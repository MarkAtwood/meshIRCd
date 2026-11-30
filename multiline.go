package main

// draft/multiline (ircv3-multiline) over client-initiated batches
// (ircv3-client-batch).

import (
	"fmt"
	"strings"
	"time"
)

const (
	multilineMaxBytes = 4096
	multilineMaxLines = 100
	clientBatchTTL    = 30 * time.Second
)

var multilineCapValue = fmt.Sprintf("max-bytes=%d,max-lines=%d", multilineMaxBytes, multilineMaxLines)

// mlLine is one line of a multiline message; concat joins it to the next
// line without a line feed.
type mlLine struct {
	text   string
	concat bool
}

// mlCombined is the message a multiline batch carries.
func mlCombined(lines []mlLine) string {
	var b strings.Builder
	for i, l := range lines {
		b.WriteString(l.text)
		if i < len(lines)-1 && !l.concat {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// clientBatch is a batch a client has opened and not yet closed. It is
// touched only from the client's read loop.
type clientBatch struct {
	ref, target, cmd string
	tags             map[string]string
	lines            []mlLine
	bytes            int
	opened           time.Time
	broken           bool // an error was reported; the rest is ignored
}

func validRefTag(ref string) bool {
	if ref == "" || len(ref) > 64 {
		return false
	}
	for _, r := range ref {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// handleClientBatch handles BATCH from a client.
func (s *Server) handleClientBatch(c *Client, msg *Message) {
	if len(msg.Params) == 0 || len(msg.Params[0]) < 2 {
		c.sendFail("BATCH", "MULTILINE_INVALID", "Malformed BATCH")
		return
	}
	sign, ref := msg.Params[0][0], msg.Params[0][1:]
	switch sign {
	case '+':
		if c.batch != nil {
			c.sendFail("BATCH", "MULTILINE_INVALID", "A batch is already open")
			c.batch.broken = true
			return
		}
		if !validRefTag(ref) {
			c.sendFail("BATCH", "INVALID_REFTAG", "Invalid reference tag", sanitizeParam(ref))
			return
		}
		if len(msg.Params) < 3 || msg.Params[1] != "draft/multiline" || !c.hasCap("draft/multiline") {
			kind := "*"
			if len(msg.Params) > 1 {
				kind = msg.Params[1]
			}
			c.sendFail("BATCH", "UNKNOWN_TYPE", "Unsupported batch type", ref, sanitizeParam(kind))
			c.batch = &clientBatch{ref: ref, broken: true, opened: time.Now()}
			return
		}
		c.batch = &clientBatch{ref: ref, target: msg.Params[2], tags: clientOnlyTags(msg.Tags), opened: time.Now()}
	case '-':
		b := c.batch
		if b == nil || b.ref != ref {
			c.sendFail("BATCH", "MULTILINE_INVALID", "No such batch is open", sanitizeParam(ref))
			return
		}
		c.batch = nil
		if b.broken {
			return
		}
		if time.Since(b.opened) > clientBatchTTL {
			c.sendFail("BATCH", "TIMEOUT", "The batch was open too long", ref)
			return
		}
		if len(b.lines) == 0 || strings.TrimSpace(mlCombined(b.lines)) == "" {
			c.sendFail("BATCH", "MULTILINE_INVALID", "A multiline message needs text")
			return
		}
		m := &Message{Command: b.cmd, Params: []string{b.target, mlCombined(b.lines)}, Tags: b.tags, lines: b.lines}
		s.handlePRIVMSG(c, m, b.cmd)
	default:
		c.sendFail("BATCH", "MULTILINE_INVALID", "Malformed BATCH")
	}
}

// batchLine takes a line tagged batch=<ref> into the open batch.
func (s *Server) batchLine(c *Client, msg *Message, ref string) {
	b := c.batch
	if b == nil || b.ref != ref {
		c.sendFail("BATCH", "MULTILINE_INVALID", "No such batch is open", sanitizeParam(ref))
		return
	}
	if b.broken {
		return
	}
	fail := func(code, why string, ctx ...string) {
		c.sendFail("BATCH", code, why, ctx...)
		b.broken = true
	}
	if time.Since(b.opened) > clientBatchTTL {
		fail("TIMEOUT", "The batch was open too long", ref)
		return
	}
	if msg.Command != "PRIVMSG" && msg.Command != "NOTICE" {
		fail("MULTILINE_INVALID", "A multiline batch holds only PRIVMSG or NOTICE")
		return
	}
	if b.cmd == "" {
		b.cmd = msg.Command
	} else if b.cmd != msg.Command {
		fail("MULTILINE_INVALID", "A multiline batch holds one kind of message")
		return
	}
	if len(msg.Params) < 2 {
		fail("MULTILINE_INVALID", "A line has no text")
		return
	}
	if !strings.EqualFold(msg.Params[0], b.target) {
		fail("MULTILINE_INVALID_TARGET", "Every line goes to the batch's target", b.target, msg.Params[0])
		return
	}
	_, concat := msg.Tags["draft/multiline-concat"]
	text := msg.Trailing()
	if concat && text == "" {
		fail("MULTILINE_INVALID", "A blank line cannot be concatenated")
		return
	}
	add := len(text)
	if len(b.lines) > 0 && !b.lines[len(b.lines)-1].concat {
		add++ // the line feed joining it to the previous line
	}
	if b.bytes+add > multilineMaxBytes {
		fail("MULTILINE_MAX_BYTES", "Too many bytes in the batch", fmt.Sprint(multilineMaxBytes))
		return
	}
	if len(b.lines)+1 > multilineMaxLines {
		fail("MULTILINE_MAX_LINES", "Too many lines in the batch", fmt.Sprint(multilineMaxLines))
		return
	}
	b.bytes += add
	b.lines = append(b.lines, mlLine{text: text, concat: concat})
}

// sendMessageTo delivers one PRIVMSG/NOTICE/TAGMSG, or a multiline one when
// lines is set: as a draft/multiline batch to a client that negotiated it,
// otherwise as its lines, without blank ones, with tags on the first only.
func (s *Server) sendMessageTo(r *Client, tags map[string]string, prefix, cmd, target, text string, lines []mlLine) {
	if lines == nil {
		s.ircv3.SendWithTags(r, tags, messageLine(prefix, cmd, target, text))
		return
	}
	if r.hasCap("draft/multiline") && r.hasCap("batch") {
		id := fmt.Sprintf("ml%d", time.Now().UnixNano())
		s.ircv3.SendWithTags(r, tags, fmt.Sprintf(":%s BATCH +%s draft/multiline %s", prefix, id, target))
		for _, l := range lines {
			t := "@batch=" + id
			if l.concat {
				t += ";draft/multiline-concat"
			}
			r.Send(t + " " + messageLine(prefix, cmd, target, l.text))
		}
		r.Send(fmt.Sprintf(":%s BATCH -%s", prefix, id))
		return
	}
	first := true
	for _, l := range lines {
		if l.text == "" {
			continue
		}
		t := tags
		if !first {
			// The msgid and the rest go on the first line only; time, and
			// an enclosing batch (history replay), go on every line.
			t = map[string]string{}
			for _, k := range []string{"time", "batch"} {
				if v, ok := tags[k]; ok {
					t[k] = v
				}
			}
		}
		s.ircv3.SendWithTags(r, t, messageLine(prefix, cmd, target, l.text))
		first = false
	}
}

// fallbackTexts are a message's lines as separate messages, for paths that
// carry one line per message (federation).
func fallbackTexts(text string, lines []mlLine) []string {
	if lines == nil {
		return []string{text}
	}
	var out []string
	for _, l := range lines {
		if l.text != "" {
			out = append(out, l.text)
		}
	}
	return out
}
