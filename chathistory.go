package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Chat history constants
const (
	DefaultHistoryLimit  = 500
	MaxHistoryPerTarget  = 1000
	MaxHistoryRequestSize = 500
)

// StoredMessage represents a message stored in history
type StoredMessage struct {
	MsgID   string    // server/seq format
	Time    time.Time // server timestamp
	Prefix  string    // sender's prefix (nick!user@host)
	Account string    // sender's account name
	DID     string    // sender's DID
	Command string    // PRIVMSG or NOTICE
	Target  string    // channel or nick
	Text    string    // message content

	// Redacted marks a message withdrawn by REDACT; it is no longer served.
	Redacted bool
	// sender is the connection that sent it, so an unauthenticated sender
	// may redact its own message for as long as it stays connected, and a
	// later holder of the nick may not.
	sender *Client
}

// HistoryBuffer is a ring buffer for storing messages
type HistoryBuffer struct {
	messages []StoredMessage
	head     int  // next write position
	size     int  // current number of messages
	capacity int
}

func newHistoryBuffer(capacity int) *HistoryBuffer {
	return &HistoryBuffer{
		messages: make([]StoredMessage, capacity),
		capacity: capacity,
	}
}

func (b *HistoryBuffer) Add(msg StoredMessage) {
	b.messages[b.head] = msg
	b.head = (b.head + 1) % b.capacity
	if b.size < b.capacity {
		b.size++
	}
}

// GetAll returns all messages in chronological order (oldest first)
func (b *HistoryBuffer) GetAll() []StoredMessage {
	if b.size == 0 {
		return nil
	}

	ordered := make([]StoredMessage, b.size)
	if b.size < b.capacity {
		// Haven't wrapped yet
		copy(ordered, b.messages[:b.size])
	} else {
		// Wrapped, head points to oldest
		copy(ordered, b.messages[b.head:])
		copy(ordered[b.capacity-b.head:], b.messages[:b.head])
	}
	result := ordered[:0]
	for _, m := range ordered {
		if !m.Redacted {
			result = append(result, m)
		}
	}
	return result
}

// redact marks the message with msgid redacted if allow approves it, and
// reports whether it was found and whether it was allowed.
func (b *HistoryBuffer) redact(msgid string, allow func(StoredMessage) bool) (found, allowed bool) {
	for i := 0; i < b.size; i++ {
		m := &b.messages[i]
		if m.MsgID != msgid || m.Redacted {
			continue
		}
		if !allow(*m) {
			return true, false
		}
		m.Redacted = true
		m.Text = ""
		return true, true
	}
	return false, false
}

// RedactChannelMessage redacts msgid in channel's history; see redact.
func (s *ChatHistoryStore) RedactChannelMessage(channel, msgid string, allow func(StoredMessage) bool) (found, allowed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	buf := s.channels[strings.ToLower(channel)]
	if buf == nil {
		return false, false
	}
	return buf.redact(msgid, allow)
}

// RedactDMMessage redacts msgid in the history between two nicks; see redact.
func (s *ChatHistoryStore) RedactDMMessage(nick1, nick2, msgid string, allow func(StoredMessage) bool) (found, allowed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	buf := s.dms[dmKey(nick1, nick2)]
	if buf == nil {
		return false, false
	}
	return buf.redact(msgid, allow)
}

// sentBy reports whether c sent m: the same connection, or the same account.
func (m StoredMessage) sentBy(c *Client) bool {
	if m.sender == c {
		return true
	}
	acct := c.Account()
	return acct != "" && m.Account == acct
}

// ChatHistoryStore manages message history for channels and DMs
type ChatHistoryStore struct {
	mu       sync.RWMutex            // guards channels and dms maps
	channels map[string]*HistoryBuffer // lowercase channel -> buffer
	dms      map[string]*HistoryBuffer // sorted nick pair -> buffer
}

func newChatHistoryStore() *ChatHistoryStore {
	return &ChatHistoryStore{
		channels: make(map[string]*HistoryBuffer),
		dms:      make(map[string]*HistoryBuffer),
	}
}

// dmKey creates a canonical key for DM history between two nicks
func dmKey(nick1, nick2 string) string {
	n1 := strings.ToLower(nick1)
	n2 := strings.ToLower(nick2)
	if n1 < n2 {
		return n1 + ":" + n2
	}
	return n2 + ":" + n1
}

// StoreChannelMessage stores a message in channel history
func (s *ChatHistoryStore) StoreChannelMessage(msg StoredMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := strings.ToLower(msg.Target)
	buf, ok := s.channels[key]
	if !ok {
		buf = newHistoryBuffer(MaxHistoryPerTarget)
		s.channels[key] = buf
	}
	buf.Add(msg)
}

// StoreDMMessage stores a message in DM history
func (s *ChatHistoryStore) StoreDMMessage(sender, recipient string, msg StoredMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := dmKey(sender, recipient)
	buf, ok := s.dms[key]
	if !ok {
		buf = newHistoryBuffer(MaxHistoryPerTarget)
		s.dms[key] = buf
	}
	buf.Add(msg)
}

// GetChannelHistory returns messages for a channel
func (s *ChatHistoryStore) GetChannelHistory(channel string) []StoredMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()

	buf := s.channels[strings.ToLower(channel)]
	if buf == nil {
		return nil
	}
	return buf.GetAll()
}

// GetDMHistory returns messages between two users
func (s *ChatHistoryStore) GetDMHistory(nick1, nick2 string) []StoredMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()

	buf := s.dms[dmKey(nick1, nick2)]
	if buf == nil {
		return nil
	}
	return buf.GetAll()
}

// GetAllDMsForUser returns all DM history for a user (aggregated)
func (s *ChatHistoryStore) GetAllDMsForUser(nick string) []StoredMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()

	nickLower := strings.ToLower(nick)
	var all []StoredMessage

	for key, buf := range s.dms {
		parts := strings.SplitN(key, ":", 2)
		if len(parts) == 2 && (parts[0] == nickLower || parts[1] == nickLower) {
			all = append(all, buf.GetAll()...)
		}
	}

	// Sort by time
	sort.Slice(all, func(i, j int) bool {
		return all[i].Time.Before(all[j].Time)
	})

	return all
}

// ChatHistoryHandler handles CHATHISTORY commands
type ChatHistoryHandler struct {
	server   *Server
	store    *ChatHistoryStore
	ircv3    *IRCv3Handler
}

func newChatHistoryHandler(server *Server, store *ChatHistoryStore, ircv3 *IRCv3Handler) *ChatHistoryHandler {
	return &ChatHistoryHandler{
		server: server,
		store:  store,
		ircv3:  ircv3,
	}
}

// Handle processes CHATHISTORY commands
func (h *ChatHistoryHandler) Handle(c *Client, msg *Message, label string) {
	if len(msg.Params) < 3 {
		c.sendFail("CHATHISTORY", "NEED_MORE_PARAMS", "Not enough parameters")
		return
	}

	subcommand := strings.ToUpper(msg.Params[0])
	target := msg.Params[1]

	switch subcommand {
	case "LATEST":
		h.handleLatest(c, target, msg.Params[2:], label)
	case "BEFORE":
		h.handleBefore(c, target, msg.Params[2:], label)
	case "AFTER":
		h.handleAfter(c, target, msg.Params[2:], label)
	case "AROUND":
		h.handleAround(c, target, msg.Params[2:], label)
	case "BETWEEN":
		h.handleBetween(c, target, msg.Params[2:], label)
	default:
		c.sendFail("CHATHISTORY", "INVALID_PARAMS", "Unknown subcommand", subcommand)
	}
}

// handleLatest handles CHATHISTORY LATEST
func (h *ChatHistoryHandler) handleLatest(c *Client, target string, params []string, label string) {
	const sub = "LATEST"
	if len(params) < 2 {
		c.sendFail("CHATHISTORY", "NEED_MORE_PARAMS", "Not enough parameters", "LATEST")
		return
	}

	reference := params[0]
	limit := parseLimit(params[1])

	messages, ok := h.getHistory(c, sub, target)
	if !ok {
		return
	}
	if messages == nil {
		h.sendEmptyBatch(c, target, label)
		return
	}

	// If reference is *, get the latest messages
	// If reference is msgid=xxx, get messages before that
	var filtered []StoredMessage
	if reference == "*" {
		// Get most recent
		start := len(messages) - limit
		if start < 0 {
			start = 0
		}
		filtered = messages[start:]
	} else {
		// Get messages before the reference
		idx := h.findByReference(messages, reference)
		if idx == -1 {
			h.sendEmptyBatch(c, target, label)
			return
		}
		start := idx - limit
		if start < 0 {
			start = 0
		}
		filtered = messages[start:idx]
	}

	h.sendBatch(c, target, filtered, label)
}

// handleBefore handles CHATHISTORY BEFORE
func (h *ChatHistoryHandler) handleBefore(c *Client, target string, params []string, label string) {
	const sub = "BEFORE"
	if len(params) < 2 {
		c.sendFail("CHATHISTORY", "NEED_MORE_PARAMS", "Not enough parameters", "BEFORE")
		return
	}

	reference := params[0]
	limit := parseLimit(params[1])

	messages, ok := h.getHistory(c, sub, target)
	if !ok {
		return
	}
	if messages == nil {
		h.sendEmptyBatch(c, target, label)
		return
	}

	idx := h.findByReference(messages, reference)
	if idx == -1 {
		h.sendEmptyBatch(c, target, label)
		return
	}

	start := idx - limit
	if start < 0 {
		start = 0
	}
	filtered := messages[start:idx]

	h.sendBatch(c, target, filtered, label)
}

// handleAfter handles CHATHISTORY AFTER
func (h *ChatHistoryHandler) handleAfter(c *Client, target string, params []string, label string) {
	const sub = "AFTER"
	if len(params) < 2 {
		c.sendFail("CHATHISTORY", "NEED_MORE_PARAMS", "Not enough parameters", "AFTER")
		return
	}

	reference := params[0]
	limit := parseLimit(params[1])

	messages, ok := h.getHistory(c, sub, target)
	if !ok {
		return
	}
	if messages == nil {
		h.sendEmptyBatch(c, target, label)
		return
	}

	idx := h.findByReference(messages, reference)
	if idx == -1 {
		h.sendEmptyBatch(c, target, label)
		return
	}

	start := idx + 1
	end := start + limit
	if end > len(messages) {
		end = len(messages)
	}
	if start >= len(messages) {
		h.sendEmptyBatch(c, target, label)
		return
	}
	filtered := messages[start:end]

	h.sendBatch(c, target, filtered, label)
}

// handleAround handles CHATHISTORY AROUND
func (h *ChatHistoryHandler) handleAround(c *Client, target string, params []string, label string) {
	const sub = "AROUND"
	if len(params) < 2 {
		c.sendFail("CHATHISTORY", "NEED_MORE_PARAMS", "Not enough parameters", "AROUND")
		return
	}

	reference := params[0]
	limit := parseLimit(params[1])

	messages, ok := h.getHistory(c, sub, target)
	if !ok {
		return
	}
	if messages == nil {
		h.sendEmptyBatch(c, target, label)
		return
	}

	idx := h.findByReference(messages, reference)
	if idx == -1 {
		h.sendEmptyBatch(c, target, label)
		return
	}

	// Distribute limit around the reference message. The reference message itself
	// counts as one of the limit, so we split (limit-1) between before and after.
	// For limit=10: halfBefore=4, halfAfter=5, plus the reference = 10 total.
	halfBefore := (limit - 1) / 2
	halfAfter := limit - 1 - halfBefore

	start := idx - halfBefore
	if start < 0 {
		start = 0
	}
	end := idx + halfAfter + 1 // +1 to include messages[idx] through messages[idx+halfAfter]
	if end > len(messages) {
		end = len(messages)
	}
	filtered := messages[start:end]

	h.sendBatch(c, target, filtered, label)
}

// handleBetween handles CHATHISTORY BETWEEN
func (h *ChatHistoryHandler) handleBetween(c *Client, target string, params []string, label string) {
	const sub = "BETWEEN"
	if len(params) < 3 {
		c.sendFail("CHATHISTORY", "NEED_MORE_PARAMS", "Not enough parameters", "BETWEEN")
		return
	}

	startRef := params[0]
	endRef := params[1]
	limit := parseLimit(params[2])

	messages, ok := h.getHistory(c, sub, target)
	if !ok {
		return
	}
	if messages == nil {
		h.sendEmptyBatch(c, target, label)
		return
	}

	startIdx := h.findByReference(messages, startRef)
	endIdx := h.findByReference(messages, endRef)

	if startIdx == -1 || endIdx == -1 {
		h.sendEmptyBatch(c, target, label)
		return
	}

	// Ensure correct order
	if startIdx > endIdx {
		startIdx, endIdx = endIdx, startIdx
	}

	// Exclude the boundary messages themselves per IRCv3 CHATHISTORY spec:
	// BETWEEN returns messages strictly between the two references, not including them.
	startIdx++
	if startIdx > endIdx {
		h.sendEmptyBatch(c, target, label)
		return
	}

	filtered := messages[startIdx:endIdx]
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}

	h.sendBatch(c, target, filtered, label)
}

// getHistory retrieves history for a target, checking permissions. ok is
// false when the target may not be read, and a FAIL has been sent.
func (h *ChatHistoryHandler) getHistory(c *Client, sub, target string) (msgs []StoredMessage, ok bool) {
	switch {
	case isValidChannel(target):
		// Channel history - check membership
		ch := h.server.getChannel(target)
		if ch == nil {
			c.sendFail("CHATHISTORY", "INVALID_TARGET", "No such channel", sub, target)
			return nil, false
		}
		// ponytail: for now, require membership; could add permission checks
		if !c.inChannel(target) {
			c.sendFail("CHATHISTORY", "INVALID_TARGET", "You're not on that channel", sub, target)
			return nil, false
		}
		return h.store.GetChannelHistory(target), true
	case target == "*":
		// All DMs for this user - returns only DMs where requesting user is a participant
		return h.store.GetAllDMsForUser(c.Nick()), true
	default:
		// DM with specific user - GetDMHistory uses dmKey which canonicalizes the pair,
		// and the key includes c.Nick(), so this only returns history the requester
		// participated in. No additional access control needed.
		return h.store.GetDMHistory(c.Nick(), target), true
	}
}

// findByReference finds a message by msgid or timestamp reference
func (h *ChatHistoryHandler) findByReference(messages []StoredMessage, ref string) int {
	switch {
	case strings.HasPrefix(ref, "msgid="):
		msgid := ref[6:]
		for i, m := range messages {
			if m.MsgID == msgid {
				return i
			}
		}
		return -1

	case strings.HasPrefix(ref, "timestamp="):
		tsStr := ref[10:]
		ts, err := time.Parse(time.RFC3339, tsStr)
		if err != nil {
			return -1
		}
		// Find first message at or after timestamp using binary search (O(log n))
		// Messages are sorted chronologically by the ring buffer
		idx := sort.Search(len(messages), func(i int) bool {
			return !messages[i].Time.Before(ts)
		})
		if idx >= len(messages) {
			// Timestamp is past all messages - return -1 so callers know "not found"
			return -1
		}
		return idx

	default:
		return -1
	}
}

// sendBatch sends a batch of history messages
func (h *ChatHistoryHandler) sendBatch(c *Client, target string, messages []StoredMessage, label string) {
	batchID := ""
	if c.hasCap("batch") {
		batchID = fmt.Sprintf("hist%d", time.Now().UnixNano())
		startTags := make(map[string]string)
		if label != "" {
			startTags["label"] = label
		}
		h.ircv3.SendWithTags(c, startTags, fmt.Sprintf(":%s BATCH +%s chathistory %s", h.server.name, batchID, target))
	}

	// Send messages
	for _, msg := range messages {
		tags := map[string]string{
			"msgid": msg.MsgID,
			// Convert to UTC before formatting with Z suffix (ircd-jwsy.2/ircd-3sgi.1)
			"time":  msg.Time.UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		if batchID != "" {
			tags["batch"] = batchID
		}
		if msg.Account != "" && c.hasCap("account-tag") {
			tags["account"] = msg.Account
		}
		if msg.DID != "" && c.hasCap("identity") {
			tags["did"] = msg.DID
		}

		line := fmt.Sprintf(":%s %s %s :%s", msg.Prefix, msg.Command, msg.Target, msg.Text)
		h.ircv3.SendWithTags(c, h.ircv3.filterTagsForClient(c, tags), line)
	}

	if batchID != "" {
		c.Send(fmt.Sprintf(":%s BATCH -%s", h.server.name, batchID))
	}
}

// sendEmptyBatch sends an empty batch (no messages found)
func (h *ChatHistoryHandler) sendEmptyBatch(c *Client, target string, label string) {
	if !c.hasCap("batch") {
		return
	}
	batchID := fmt.Sprintf("hist%d", time.Now().UnixNano())

	startTags := make(map[string]string)
	if label != "" {
		startTags["label"] = label
	}
	h.ircv3.SendWithTags(c, startTags, fmt.Sprintf(":%s BATCH +%s chathistory %s", h.server.name, batchID, target))
	c.Send(fmt.Sprintf(":%s BATCH -%s", h.server.name, batchID))
}

// parseLimit parses a limit parameter with bounds checking
func parseLimit(s string) int {
	limit, err := strconv.Atoi(s)
	if err != nil || limit <= 0 {
		return DefaultHistoryLimit
	}
	if limit > MaxHistoryRequestSize {
		return MaxHistoryRequestSize
	}
	return limit
}
