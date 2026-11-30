package main

// draft/metadata-2 (ircv3-metadata.md): user and channel key/value metadata,
// key subscriptions, and notifications to subscribers.
//
// The "identity" user key is meshIRCd's own (IDENTITY.md): it can be set only
// with a proof answering an IDENTITY CHALLENGE, is stored on the client as
// c.identity, and is exempt from maxMetaValueBytes because a DID document is
// larger; its own bound is maxIdentitySize.

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	RPL_WHOISKEYVALUE     = "760"
	RPL_KEYVALUE          = "761"
	RPL_KEYNOTSET         = "766"
	RPL_METADATASUBOK     = "770"
	RPL_METADATAUNSUBOK   = "771"
	RPL_METADATASUBS      = "772"
	RPL_METADATASYNCLATER = "774"

	maxMetaSubs       = 50
	maxMetaKeys       = 20
	// maxMetaValueBytes is what fits in one 512-octet METADATA SET line with a
	// key and target; a longer value could not arrive anyway.
	maxMetaValueBytes = 300
	// metaJoinSyncLimit is the largest channel whose members' metadata is sent
	// on JOIN; past it the joiner is told to SYNC later (774).
	metaJoinSyncLimit = 100

	identityKey = "identity"
)

// metadataCapValue is the draft/metadata-2 CAP LS 302 value.
var metadataCapValue = fmt.Sprintf("max-subs=%d,max-keys=%d,max-value-bytes=%d", maxMetaSubs, maxMetaKeys, maxMetaValueBytes)

// validMetaKey: one or more of a-z 0-9 _ . / -.
func validMetaKey(k string) bool {
	if k == "" {
		return false
	}
	for _, r := range k {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '/' || r == '-') {
			return false
		}
	}
	return true
}

// ChannelMetadata holds channel keys, by lowercase channel name.
type ChannelMetadata struct {
	mu   sync.RWMutex
	keys map[string]map[string]string
}

func newChannelMetadata() *ChannelMetadata {
	return &ChannelMetadata{keys: make(map[string]map[string]string)}
}

func (m *ChannelMetadata) all(ch string) map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(m.keys[strings.ToLower(ch)]))
	for k, v := range m.keys[strings.ToLower(ch)] {
		out[k] = v
	}
	return out
}

// set stores value (or removes the key when del) and reports whether the key
// was set before and whether the channel is now over maxMetaKeys.
func (m *ChannelMetadata) set(ch, key, value string, del bool) (wasSet, full bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lc := strings.ToLower(ch)
	keys := m.keys[lc]
	_, wasSet = keys[key]
	if del {
		delete(keys, key)
		return wasSet, false
	}
	if keys == nil {
		keys = make(map[string]string)
		m.keys[lc] = keys
	}
	if !wasSet && len(keys) >= maxMetaKeys {
		return false, true
	}
	keys[key] = value
	return wasSet, false
}

func (m *ChannelMetadata) drop(ch string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.keys, strings.ToLower(ch))
}

// userMetadata returns c's keys, identity included.
func (c *Client) userMetadata() map[string]string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]string, len(c.metadata)+1)
	for k, v := range c.metadata {
		out[k] = v
	}
	if c.identity != "" {
		out[identityKey] = c.identity
	}
	return out
}

func (c *Client) subscribed(key string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.metaSubs[key]
}

// wantsMetadata reports whether c is to be told about key.
func (c *Client) wantsMetadata(key string) bool {
	return c.hasCap("draft/metadata-2") && c.subscribed(key)
}

func metadataLine(server, target, key, value string) string {
	return fmt.Sprintf(":%s METADATA %s %s * :%s", server, target, key, value)
}

// sortedKeys returns m's keys in order, so replies are deterministic.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// metaBatch wraps body in a "metadata" batch for target when c negotiated
// batch, which metadata-2 requires.
func (s *Server) metaBatch(c *Client, kind, target string, body func(tag string)) {
	if !c.hasCap("batch") {
		body("")
		return
	}
	id := fmt.Sprintf("meta%d", time.Now().UnixNano())
	if target == "" {
		c.Send(fmt.Sprintf(":%s BATCH +%s %s", s.name, id, kind))
	} else {
		c.Send(fmt.Sprintf(":%s BATCH +%s %s %s", s.name, id, kind, target))
	}
	body("@batch=" + id + " ")
	c.Send(fmt.Sprintf(":%s BATCH -%s", s.name, id))
}

// evIsOp asks whether c is an operator of the channel.
type evIsOp struct {
	client *Client
	reply  chan bool
}

func (ev evIsOp) handle(ch *Channel) { ev.reply <- ch.isOp(ev.client) }

func (s *Server) isChanOp(ch *Channel, c *Client) bool {
	reply := make(chan bool, 1)
	if !ch.sendChanEventWithTimeout(evIsOp{client: c, reply: reply}, 2*time.Second) {
		return false
	}
	select {
	case ok := <-reply:
		return ok
	case <-time.After(2 * time.Second):
		return false
	}
}

// metaTarget resolves a METADATA target. For a user it returns the client and
// the name to show; for a channel, the channel.
func (s *Server) metaTarget(c *Client, target string) (user *Client, ch *Channel, name string, ok bool) {
	if target == "*" {
		return c, nil, c.Nick(), true
	}
	if isValidChannel(target) {
		if ch = s.getChannel(target); ch != nil {
			return nil, ch, ch.name, true
		}
		return nil, nil, "", false
	}
	if u := s.getClient(target); u != nil {
		return u, nil, u.Nick(), true
	}
	return nil, nil, "", false
}

func (s *Server) handleMETADATA(c *Client, msg *Message) {
	if !c.hasCap("draft/metadata-2") {
		c.SendNumeric(ERR_UNKNOWNCOMMAND, "METADATA :Unknown command")
		return
	}
	if len(msg.Params) < 2 {
		c.sendFail("METADATA", "NEED_MORE_PARAMS", "Not enough parameters")
		return
	}
	target := msg.Params[0]
	sub := strings.ToUpper(msg.Params[1])
	args := msg.Params[2:]

	switch sub {
	case "SUB", "UNSUB", "SUBS":
		s.metadataSubs(c, sub, args)
		return
	case "GET", "LIST", "SET", "CLEAR", "SYNC":
	default:
		c.sendFail("METADATA", "SUBCOMMAND_INVALID", "invalid subcommand", msg.Params[1])
		return
	}

	user, ch, name, ok := s.metaTarget(c, target)
	if !ok {
		c.sendFail("METADATA", "INVALID_TARGET", "invalid metadata target", target)
		return
	}
	current := func() map[string]string {
		if user != nil {
			return user.userMetadata()
		}
		return s.chanMeta.all(ch.name)
	}

	switch sub {
	case "GET":
		if len(args) == 0 {
			c.sendFail("METADATA", "NEED_MORE_PARAMS", "Not enough parameters")
			return
		}
		vals := current()
		s.metaBatch(c, "metadata", name, func(tag string) {
			for _, k := range args {
				k = strings.ToLower(k)
				if !validMetaKey(k) {
					c.Send(tag + fmt.Sprintf(":%s FAIL METADATA KEY_INVALID %s :invalid key", s.name, sanitizeParam(k)))
				} else if v, ok := vals[k]; ok {
					c.Send(tag + fmt.Sprintf(":%s %s %s %s %s * :%s", s.name, RPL_KEYVALUE, c.Nick(), name, k, v))
				} else {
					c.Send(tag + fmt.Sprintf(":%s %s %s %s %s :key not set", s.name, RPL_KEYNOTSET, c.Nick(), name, k))
				}
			}
		})

	case "LIST":
		vals := current()
		s.metaBatch(c, "metadata", name, func(tag string) {
			for _, k := range sortedKeys(vals) {
				c.Send(tag + fmt.Sprintf(":%s %s %s %s %s * :%s", s.name, RPL_KEYVALUE, c.Nick(), name, k, vals[k]))
			}
		})

	case "SYNC":
		s.metaBatch(c, "metadata", name, func(tag string) {
			if user != nil {
				s.sendSubscribed(c, tag, name, user.userMetadata())
				return
			}
			s.sendSubscribed(c, tag, name, s.chanMeta.all(ch.name))
			for _, m := range s.channelMembers(ch) {
				if m != c {
					s.sendSubscribed(c, tag, m.Nick(), m.userMetadata())
				}
			}
		})

	case "SET", "CLEAR":
		if user != nil && user != c {
			key := "*"
			if sub == "SET" && len(args) > 0 {
				key = sanitizeParam(strings.ToLower(args[0]))
			}
			c.sendFail("METADATA", "KEY_NO_PERMISSION", "permission denied", name, key)
			return
		}
		if ch != nil && !s.isChanOp(ch, c) {
			key := "*"
			if sub == "SET" && len(args) > 0 {
				key = sanitizeParam(strings.ToLower(args[0]))
			}
			c.sendFail("METADATA", "KEY_NO_PERMISSION", "permission denied", name, key)
			return
		}
		if sub == "CLEAR" {
			vals := current()
			s.metaBatch(c, "metadata", name, func(tag string) {
				for _, k := range sortedKeys(vals) {
					s.applyMetadata(c, user, ch, name, k, "", true)
					c.Send(tag + fmt.Sprintf(":%s %s %s %s %s :key not set", s.name, RPL_KEYNOTSET, c.Nick(), name, k))
				}
			})
			return
		}
		if len(args) == 0 {
			c.sendFail("METADATA", "NEED_MORE_PARAMS", "Not enough parameters")
			return
		}
		key := strings.ToLower(args[0])
		if !validMetaKey(key) {
			c.sendFail("METADATA", "KEY_INVALID", "invalid key", key)
			return
		}
		del := len(args) < 2
		value := ""
		if !del {
			value = args[len(args)-1]
		}
		if key == identityKey {
			if ch != nil {
				c.sendFail("METADATA", "KEY_NO_PERMISSION", "permission denied", name, key)
				return
			}
			if !del && !s.verifyIdentityValue(c, value) {
				return
			}
		} else if len(value) > maxMetaValueBytes {
			c.sendFail("METADATA", "VALUE_INVALID", "value is too long or not UTF8")
			return
		}
		if del {
			if _, set := current()[key]; !set {
				c.sendFail("METADATA", "KEY_NOT_SET", "key not set", name, key)
				return
			}
		}
		if !s.applyMetadata(c, user, ch, name, key, value, del) {
			c.sendFail("METADATA", "LIMIT_REACHED", "metadata limit reached", name)
			return
		}
		if del {
			c.SendNumeric(RPL_KEYNOTSET, fmt.Sprintf("%s %s :key not set", name, key))
		} else {
			c.SendNumeric(RPL_KEYVALUE, fmt.Sprintf("%s %s * :%s", name, key, value))
		}
	}
}

// sanitizeParam makes s safe as a middle parameter of a reply.
func sanitizeParam(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\r' || r == '\n' || r == 0 {
			return -1
		}
		return r
	}, s)
	s = strings.TrimLeft(s, ":")
	if s == "" {
		return "*"
	}
	return s
}

// sendSubscribed sends c the keys of vals it subscribed to, as METADATA lines.
func (s *Server) sendSubscribed(c *Client, tag, target string, vals map[string]string) {
	for _, k := range sortedKeys(vals) {
		if c.subscribed(k) {
			c.Send(tag + metadataLine(s.name, target, k, vals[k]))
		}
	}
}

// applyMetadata stores a change and notifies subscribers. It returns false
// when the target already holds maxMetaKeys keys.
func (s *Server) applyMetadata(setter, user *Client, ch *Channel, name, key, value string, del bool) bool {
	if user != nil {
		user.mu.Lock()
		if key == identityKey {
			if del {
				user.identity, user.did, user.identityVerified = "", "", false
			} // a value was stored by verifyIdentityValue
		} else {
			if user.metadata == nil {
				user.metadata = make(map[string]string)
			}
			if _, had := user.metadata[key]; !had && !del && len(user.metadata) >= maxMetaKeys {
				user.mu.Unlock()
				return false
			}
			if del {
				delete(user.metadata, key)
			} else {
				user.metadata[key] = value
			}
		}
		user.mu.Unlock()
		if key == identityKey && s.federation != nil {
			s.federation.BroadcastIdentityUpdate(user, value)
		}
		line := metadataLine(s.name, name, key, value)
		for _, m := range s.metadataAudience(user) {
			if m != setter && m.wantsMetadata(key) {
				m.Send(line)
			}
		}
		return true
	}

	if _, full := s.chanMeta.set(ch.name, key, value, del); full {
		return false
	}
	line := metadataLine(s.name, name, key, value)
	for _, m := range s.channelMembers(ch) {
		if m != setter && m.wantsMetadata(key) {
			m.Send(line)
		}
	}
	return true
}

// metadataAudience is who hears about u's metadata: everyone sharing a
// channel with u, and everyone monitoring u.
func (s *Server) metadataAudience(u *Client) []*Client {
	out := s.commonMembers(u)
	seen := map[*Client]bool{u: true}
	for _, m := range out {
		seen[m] = true
	}
	nick := strings.ToLower(u.Nick())
	s.mu.RLock()
	for _, other := range s.clients {
		if seen[other] {
			continue
		}
		other.mu.RLock()
		watching := other.monitor[nick]
		other.mu.RUnlock()
		if watching {
			out = append(out, other)
		}
	}
	s.mu.RUnlock()
	return out
}

// channelMembers lists ch's local members, asked on its goroutine.
func (s *Server) channelMembers(ch *Channel) []*Client {
	reply := make(chan []*Client, 1)
	if !ch.sendChanEventWithTimeout(evMembers{reply: reply}, 2*time.Second) {
		return nil
	}
	select {
	case ms := <-reply:
		return ms
	case <-time.After(2 * time.Second):
		return nil
	}
}

func (s *Server) metadataSubs(c *Client, sub string, keys []string) {
	switch sub {
	case "SUBS":
		c.mu.RLock()
		subs := make([]string, 0, len(c.metaSubs))
		for k := range c.metaSubs {
			subs = append(subs, k)
		}
		c.mu.RUnlock()
		sort.Strings(subs)
		s.metaBatch(c, "metadata-subs", "", func(tag string) {
			for len(subs) > 0 {
				n := len(subs)
				if n > 10 {
					n = 10
				}
				c.Send(tag + fmt.Sprintf(":%s %s %s %s", s.name, RPL_METADATASUBS, c.Nick(), strings.Join(subs[:n], " ")))
				subs = subs[n:]
			}
		})
		return
	}
	if len(keys) == 0 {
		c.sendFail("METADATA", "NEED_MORE_PARAMS", "Not enough parameters")
		return
	}

	var ok []string
	for i, k := range keys {
		k = strings.ToLower(k)
		if !validMetaKey(k) {
			c.sendFail("METADATA", "KEY_INVALID", "invalid key", sanitizeParam(k))
			continue
		}
		c.mu.Lock()
		if c.metaSubs == nil {
			c.metaSubs = make(map[string]bool)
		}
		if sub == "SUB" && !c.metaSubs[k] && len(c.metaSubs) >= maxMetaSubs {
			c.mu.Unlock()
			_ = i
			c.sendFail("METADATA", "TOO_MANY_SUBS", "too many subscriptions", k)
			break
		}
		if sub == "SUB" {
			c.metaSubs[k] = true
		} else {
			delete(c.metaSubs, k)
		}
		c.mu.Unlock()
		ok = append(ok, k)
	}
	if len(ok) == 0 {
		return
	}
	num := RPL_METADATASUBOK
	if sub == "UNSUB" {
		num = RPL_METADATAUNSUBOK
	}
	c.SendNumeric(num, strings.Join(ok, " "))
}

// metadataOnJoin runs on ch's goroutine after c joins: c is sent the
// channel's and members' subscribed keys (or 774 for a large channel), and
// subscribed members are sent c's.
func (s *Server) metadataOnJoin(ch *Channel, c *Client) {
	members := make([]*Client, 0, len(ch.members))
	for m := range ch.members {
		members = append(members, m)
	}
	if c.hasCap("draft/metadata-2") {
		if len(members) > metaJoinSyncLimit {
			c.SendNumeric(RPL_METADATASYNCLATER, ch.name)
		} else {
			s.sendSubscribed(c, "", ch.name, s.chanMeta.all(ch.name))
			for _, m := range members {
				if m != c {
					s.sendSubscribed(c, "", m.Nick(), m.userMetadata())
				}
			}
		}
	}
	mine := c.userMetadata()
	if len(mine) == 0 {
		return
	}
	for _, m := range members {
		if m != c && m.hasCap("draft/metadata-2") {
			s.sendSubscribed(m, "", c.Nick(), mine)
		}
	}
}

// metadataOnRegister sends a metadata-2 client its own metadata, in a batch,
// as registration completes.
func (s *Server) metadataOnRegister(c *Client) {
	if !c.hasCap("draft/metadata-2") {
		return
	}
	vals := c.userMetadata()
	s.metaBatch(c, "metadata", c.Nick(), func(tag string) {
		for _, k := range sortedKeys(vals) {
			c.Send(tag + metadataLine(s.name, c.Nick(), k, vals[k]))
		}
	})
}

// whoisMetadata sends 760 for each of target's keys to a metadata-2 client.
func (s *Server) whoisMetadata(c, target *Client) {
	if !c.hasCap("draft/metadata-2") {
		return
	}
	vals := target.userMetadata()
	for _, k := range sortedKeys(vals) {
		if k == identityKey {
			continue // a whole DID document is too long for WHOIS; 320 names the DID
		}
		c.SendNumeric(RPL_WHOISKEYVALUE, fmt.Sprintf("%s %s * :%s", target.Nick(), k, vals[k]))
	}
}

// verifyIdentityValue checks an identity document against c's pending
// challenge and, if it verifies, stores it. On failure a FAIL is sent.
func (s *Server) verifyIdentityValue(c *Client, value string) bool {
	fail := func(why string) bool {
		c.sendFail("METADATA", "VALUE_INVALID", why, identityKey)
		return false
	}
	if len(value) > maxIdentitySize {
		return fail(fmt.Sprintf("Identity document too large (max %d bytes)", maxIdentitySize))
	}
	if err := validateJSONDepth([]byte(value), maxJSONDepth); err != nil {
		log.Printf("METADATA SET identity: JSON too deeply nested from %s", c.Nick())
		return fail("JSON nesting too deep")
	}
	var doc IdentityDocument
	if err := json.Unmarshal([]byte(value), &doc); err != nil {
		log.Printf("METADATA SET identity: JSON parse error from %s: %v", c.Nick(), err)
		return fail("Invalid JSON-LD document")
	}
	pending := s.challenges.Get(c)
	if pending == "" {
		return fail("No pending challenge; use IDENTITY CHALLENGE first")
	}
	if doc.Proof == nil || doc.Proof.Challenge != pending {
		return fail("Challenge mismatch; proof must use server-issued challenge")
	}
	// One-shot: cleared before verifying, so a failed proof cannot be replayed.
	s.challenges.Clear(c)
	if err := VerifyIdentityProof(&doc, c.Nick(), s.name); err != nil {
		log.Printf("METADATA SET identity: signature verification failed for %s: %v", c.Nick(), err)
		return fail("Signature verification failed")
	}
	c.mu.Lock()
	c.identity = value
	c.did = doc.ID
	c.identityVerified = true
	c.mu.Unlock()
	return true
}
