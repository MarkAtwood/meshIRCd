package main

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// IRCv3 SASL numerics
const (
	RPL_LOGGEDIN    = "900"
	RPL_LOGGEDOUT   = "901"
	ERR_NICKLOCKED  = "902"
	RPL_SASLSUCCESS = "903"
	ERR_SASLFAIL    = "904"
	ERR_SASLTOOLONG = "905"
	ERR_SASLABORTED = "906"
	ERR_SASLALREADY = "907"
	RPL_SASLMECHS   = "908"
)

// SASL states
type SASLState int

const (
	SASLNone SASLState = iota
	SASLInitiated
	SASLWaitingResponse
	SASLCompleted
)

// SASLSession tracks SASL authentication state for a client
type SASLSession struct {
	State     SASLState
	Mechanism string
	Buffer    []byte // accumulated AUTHENTICATE data
}

// Account represents an authenticated user account
type Account struct {
	Name     string // nick/account name
	DID      string // did:key or did:web
	Password string // plaintext password for PLAIN (ponytail: production would use argon2/bcrypt)
}

// AccountStore manages user accounts
type AccountStore struct {
	mu       sync.RWMutex
	accounts map[string]*Account  // lowercase account name -> account
	byDID    map[string]*Account  // did -> account
}

func newAccountStore() *AccountStore {
	return &AccountStore{
		accounts: make(map[string]*Account),
		byDID:    make(map[string]*Account),
	}
}

func (s *AccountStore) Register(account *Account) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(account.Name)
	s.accounts[key] = account
	if account.DID != "" {
		s.byDID[account.DID] = account
	}
}

func (s *AccountStore) GetByName(name string) *Account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.accounts[strings.ToLower(name)]
}

func (s *AccountStore) GetByDID(did string) *Account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byDID[did]
}

// RegisterOrGet atomically registers a new account or returns the existing one if the DID is already registered.
// This prevents race conditions where two connections with the same DID register simultaneously.
func (s *AccountStore) RegisterOrGet(account *Account) *Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing := s.byDID[account.DID]; existing != nil {
		return existing
	}
	key := strings.ToLower(account.Name)
	s.accounts[key] = account
	if account.DID != "" {
		s.byDID[account.DID] = account
	}
	return account
}

// MessageIDGenerator generates unique message IDs in server/seq format
type MessageIDGenerator struct {
	serverName string
	seq        uint64
}

func newMessageIDGenerator(serverName string) *MessageIDGenerator {
	return &MessageIDGenerator{serverName: serverName}
}

func (g *MessageIDGenerator) Next() string {
	seq := atomic.AddUint64(&g.seq, 1)
	return fmt.Sprintf("%s/%d", g.serverName, seq)
}

// LabeledResponse tracks client labels for response correlation
type LabeledResponseTracker struct {
	mu     sync.RWMutex
	labels map[*Client]string // current label per client
}

func newLabeledResponseTracker() *LabeledResponseTracker {
	return &LabeledResponseTracker{
		labels: make(map[*Client]string),
	}
}

func (t *LabeledResponseTracker) SetLabel(c *Client, label string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if label == "" {
		delete(t.labels, c)
	} else {
		t.labels[c] = label
	}
}

func (t *LabeledResponseTracker) GetLabel(c *Client) string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.labels[c]
}

func (t *LabeledResponseTracker) ClearLabel(c *Client) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.labels, c)
}

// ParsedIRCMessage extends Message with IRCv3 message tags
type ParsedIRCMessage struct {
	*Message
	Tags map[string]string
	size int // octets of the line as received, for STATS m
}

// ParseMessageWithTags parses an IRC message including IRCv3 tags
func ParseMessageWithTags(line string) *ParsedIRCMessage {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil
	}
	size := len(line) + 2

	tags := make(map[string]string)

	// Parse tags (starts with @)
	if line[0] == '@' {
		idx := strings.Index(line, " ")
		if idx == -1 {
			return nil
		}
		tagStr := line[1:idx]
		line = line[idx+1:]

		for _, tag := range strings.Split(tagStr, ";") {
			if eqIdx := strings.Index(tag, "="); eqIdx != -1 {
				key := tag[:eqIdx]
				value := unescapeTagValue(tag[eqIdx+1:])
				tags[key] = value
			} else {
				tags[tag] = ""
			}
		}
	}

	msg := parseMessage(line)
	if msg == nil {
		return nil
	}

	return &ParsedIRCMessage{
		Message: msg,
		Tags:    tags,
		size:    size,
	}
}

// unescapeTagValue unescapes IRCv3 tag values
// IMPORTANT: Backslash must be processed FIRST to avoid double-unescaping.
// Example: input "\\:" should become "\:" (escaped backslash + literal colon),
// not ";" (which would happen if we processed \: before \\).
func unescapeTagValue(s string) string {
	s = strings.ReplaceAll(s, "\\\\", "\x00") // placeholder for literal backslash
	s = strings.ReplaceAll(s, "\\:", ";")
	s = strings.ReplaceAll(s, "\\s", " ")
	s = strings.ReplaceAll(s, "\\r", "\r")
	s = strings.ReplaceAll(s, "\\n", "\n")
	s = strings.ReplaceAll(s, "\x00", "\\") // restore literal backslashes
	return s
}

// escapeTagValue escapes a value for IRCv3 message tags
// IMPORTANT: Backslash must be escaped FIRST to avoid double-escaping other sequences.
// Example: if we escaped ";" to "\:" first, then escaped "\" to "\\",
// the result would be "\\:" instead of the correct "\:".
func escapeTagValue(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, ";", "\\:")
	s = strings.ReplaceAll(s, " ", "\\s")
	s = strings.ReplaceAll(s, "\r", "\\r")
	s = strings.ReplaceAll(s, "\n", "\\n")
	return s
}

// FormatTags formats tags for an IRC message per IRCv3 message-tags spec.
// Returns empty string if no tags, otherwise "@key=value;key2=value2 " with trailing space.
// Keys are sorted for deterministic output (aids testing and debugging).
func FormatTags(tags map[string]string) string {
	if len(tags) == 0 {
		return ""
	}

	// Sort keys for deterministic output
	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(tags))
	for _, k := range keys {
		v := tags[k]
		if v == "" {
			parts = append(parts, k)
		} else {
			parts = append(parts, k+"="+escapeTagValue(v))
		}
	}
	return "@" + strings.Join(parts, ";") + " "
}

// ServerTime returns the current time in IRCv3 server-time format (ISO 8601 with milliseconds).
// Format: "2006-01-02T15:04:05.000Z"
func ServerTime() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

// ExtractDIDFromTLSCert extracts a did:key from a TLS client certificate
// The cert must contain an Ed25519 public key
func ExtractDIDFromTLSCert(tlsState *tls.ConnectionState) (string, error) {
	if tlsState == nil {
		return "", fmt.Errorf("no TLS connection state")
	}

	if len(tlsState.PeerCertificates) == 0 {
		return "", fmt.Errorf("no client certificate presented")
	}

	cert := tlsState.PeerCertificates[0]

	// Extract public key from certificate
	// Only Ed25519 keys are supported for DID derivation
	if pubKey, ok := cert.PublicKey.(ed25519.PublicKey); ok {
		return CreateDIDKey(pubKey), nil
	}
	return "", fmt.Errorf("certificate does not contain Ed25519 key")
}

// SASL PLAIN authentication
// Format: base64(authzid \0 authcid \0 password)
func ParseSASLPlain(data []byte) (authzid, authcid, password string, err error) {
	decoded, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil {
		return "", "", "", fmt.Errorf("invalid base64: %w", err)
	}

	parts := strings.SplitN(string(decoded), "\x00", 3)
	if len(parts) != 3 {
		return "", "", "", fmt.Errorf("invalid PLAIN format: expected 3 parts, got %d", len(parts))
	}

	authzid = parts[0]
	authcid = parts[1]
	password = parts[2]

	// If authzid is empty, use authcid
	if authzid == "" {
		authzid = authcid
	}

	return authzid, authcid, password, nil
}

// IRCv3Handler handles IRCv3-specific protocol extensions
type IRCv3Handler struct {
	server       *Server
	msgIDGen     *MessageIDGenerator
	accounts     *AccountStore
	labelTracker *LabeledResponseTracker
}

func newIRCv3Handler(server *Server) *IRCv3Handler {
	return &IRCv3Handler{
		server:       server,
		msgIDGen:     newMessageIDGenerator(server.name),
		accounts:     newAccountStore(),
		labelTracker: newLabeledResponseTracker(),
	}
}

// HandleAUTHENTICATE processes SASL AUTHENTICATE commands
func (h *IRCv3Handler) HandleAUTHENTICATE(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "AUTHENTICATE :Not enough parameters")
		return
	}

	// Check if already authenticated (read under lock for safety)
	c.mu.RLock()
	account := c.account
	saslState := c.sasl.State
	c.mu.RUnlock()

	if account != "" {
		c.SendNumeric(ERR_SASLALREADY, ":You have already authenticated")
		return
	}

	// Check if SASL capability was requested
	// Note: c.caps is populated during CAP negotiation before registration
	// and is not modified after, so this read is safe without locks
	if !c.hasCap("sasl") {
		c.SendNumeric(ERR_SASLFAIL, ":SASL authentication failed (capability not enabled)")
		return
	}

	param := msg.Params[0]

	switch saslState {
	case SASLNone:
		// Initial mechanism selection
		mechanism := strings.ToUpper(param)
		switch mechanism {
		case "EXTERNAL":
			c.sasl.State = SASLWaitingResponse
			c.sasl.Mechanism = mechanism
			c.Send(fmt.Sprintf(":%s AUTHENTICATE +", h.server.name))
		case "PLAIN":
			c.sasl.State = SASLWaitingResponse
			c.sasl.Mechanism = mechanism
			c.Send(fmt.Sprintf(":%s AUTHENTICATE +", h.server.name))
		case "OIDC":
			if !OIDCEnabled() {
				c.SendNumeric(ERR_SASLFAIL, ":OIDC not configured on this server")
				return
			}
			// Start device flow in background
			go h.authOIDCDeviceFlow(c)
		case "*":
			// Abort SASL
			c.sasl = SASLSession{}
			c.SendNumeric(ERR_SASLABORTED, ":SASL authentication aborted")
		default:
			c.SendNumeric(ERR_SASLFAIL, fmt.Sprintf(":SASL mechanism %s not supported", mechanism))
			mechs := "EXTERNAL,PLAIN"
			if OIDCEnabled() {
				mechs += ",OIDC"
			}
			c.SendNumeric(RPL_SASLMECHS, mechs+" :are available SASL mechanisms")
		}

	case SASLInitiated:
		// Unexpected message in SASLInitiated state - abort
		c.sasl = SASLSession{}
		c.SendNumeric(ERR_SASLFAIL, ":Unexpected AUTHENTICATE in initiated state")

	case SASLWaitingResponse:
		if param == "*" {
			// Abort
			c.sasl = SASLSession{}
			c.SendNumeric(ERR_SASLABORTED, ":SASL authentication aborted")
			return
		}

		if param == "+" {
			// Empty response, valid for EXTERNAL
			h.finishSASL(c, nil)
			return
		}

		// Accumulate data (for multi-line responses)
		if len(param) == 400 {
			// Check if adding this chunk would exceed the limit
			if len(c.sasl.Buffer)+len(param) > 8192 {
				c.sasl = SASLSession{}
				c.SendNumeric(ERR_SASLTOOLONG, ":SASL message too long")
				return
			}
			// More data coming - store result of append back to Buffer
			c.sasl.Buffer = append(c.sasl.Buffer, []byte(param)...)
			return
		}

		// Final chunk - check size limit before combining
		// (ircd-kb6u.1/ircd-8osl.2: final chunk could exceed 8192 limit)
		if len(c.sasl.Buffer)+len(param) > 8192 {
			c.sasl = SASLSession{}
			c.SendNumeric(ERR_SASLTOOLONG, ":SASL message too long")
			return
		}

		// Final chunk - combine accumulated buffer with final param
		// Note: data captures the result (intentionally not assigned back to c.sasl.Buffer)
		// because we clear the buffer next line and pass data to finishSASL
		data := append(c.sasl.Buffer, []byte(param)...)
		c.sasl.Buffer = nil // clear buffer before finishing
		h.finishSASL(c, data)

	case SASLCompleted:
		c.SendNumeric(ERR_SASLALREADY, ":You have already authenticated")
	}
}

// finishSASL completes SASL authentication
func (h *IRCv3Handler) finishSASL(c *Client, data []byte) {
	defer func() {
		c.sasl = SASLSession{}
	}()

	switch c.sasl.Mechanism {
	case "EXTERNAL":
		h.authExternal(c)
	case "PLAIN":
		h.authPlain(c, data)
	default:
		c.SendNumeric(ERR_SASLFAIL, ":SASL authentication failed")
	}
}

// authExternal authenticates via TLS client certificate
func (h *IRCv3Handler) authExternal(c *Client) {
	tlsConn, ok := c.conn.(*tls.Conn)
	if !ok {
		c.SendNumeric(ERR_SASLFAIL, ":SASL EXTERNAL requires TLS")
		return
	}

	tlsState := tlsConn.ConnectionState()
	did, err := ExtractDIDFromTLSCert(&tlsState)
	if err != nil {
		c.SendNumeric(ERR_SASLFAIL, fmt.Sprintf(":SASL EXTERNAL failed: %s", err.Error()))
		return
	}

	// Look up account by DID, or auto-register atomically to prevent race conditions
	account := h.accounts.RegisterOrGet(&Account{
		Name: c.Nick(),
		DID:  did,
	})

	h.completeAuth(c, account)
}

// authPlain authenticates via username/password
func (h *IRCv3Handler) authPlain(c *Client, data []byte) {
	_, authcid, password, err := ParseSASLPlain(data)
	if err != nil {
		c.SendNumeric(ERR_SASLFAIL, ":SASL PLAIN: invalid format")
		return
	}

	account := h.accounts.GetByName(authcid)
	if account == nil || account.Password == "" {
		c.SendNumeric(ERR_SASLFAIL, ":SASL authentication failed")
		return
	}

	// ponytail: simple password check, production would use argon2/bcrypt
	// Use constant-time comparison to prevent timing attacks
	if subtle.ConstantTimeCompare([]byte(account.Password), []byte(password)) != 1 {
		c.SendNumeric(ERR_SASLFAIL, ":SASL authentication failed")
		return
	}

	h.completeAuth(c, account)
}

// completeAuth finishes successful authentication
func (h *IRCv3Handler) completeAuth(c *Client, account *Account) {
	c.mu.Lock()
	c.account = account.Name
	c.did = account.DID
	c.sasl.State = SASLCompleted
	c.mu.Unlock()

	c.SendNumeric(RPL_LOGGEDIN, fmt.Sprintf("%s %s :You are now logged in as %s", c.Prefix(), account.Name, account.Name))
	c.SendNumeric(RPL_SASLSUCCESS, ":SASL authentication successful")
	h.server.accountChanged(c)
}

// authOIDCDeviceFlow handles OIDC device flow authentication
func (h *IRCv3Handler) authOIDCDeviceFlow(c *Client) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// Start device flow
	deviceResp, err := oidcProvider.StartDeviceFlow(ctx)
	if err != nil {
		c.SendNumeric(ERR_SASLFAIL, fmt.Sprintf(":OIDC error: %v", err))
		c.sasl = SASLSession{}
		return
	}

	// Send verification URL to user
	verifyURL := deviceResp.VerificationURIComplete
	if verifyURL == "" {
		verifyURL = deviceResp.VerificationURI
	}
	c.Send(fmt.Sprintf(":%s NOTICE %s :Visit %s", h.server.name, c.Nick(), verifyURL))
	if deviceResp.UserCode != "" {
		c.Send(fmt.Sprintf(":%s NOTICE %s :Enter code: %s", h.server.name, c.Nick(), deviceResp.UserCode))
	}
	c.Send(fmt.Sprintf(":%s NOTICE %s :Waiting for authentication...", h.server.name, c.Nick()))

	// Poll for token
	tokenResp, err := oidcProvider.PollForToken(ctx, deviceResp.DeviceCode, deviceResp.Interval)
	if err != nil {
		c.SendNumeric(ERR_SASLFAIL, fmt.Sprintf(":OIDC authentication failed: %v", err))
		c.sasl = SASLSession{}
		return
	}

	// Get user info
	userInfo, err := oidcProvider.GetUserInfo(ctx, tokenResp)
	if err != nil {
		c.SendNumeric(ERR_SASLFAIL, fmt.Sprintf(":Failed to get user info: %v", err))
		c.sasl = SASLSession{}
		return
	}

	// Create account from OIDC identity
	nick := userInfo.GetNick()
	account := &Account{
		Name: nick + "_oidc",
	}
	if userInfo.Sub != "" {
		account.DID = "oidc:" + userInfo.Sub
	}

	// Complete authentication
	c.mu.Lock()
	c.account = account.Name
	c.did = account.DID
	c.modes['r'] = true // verified
	c.sasl.State = SASLCompleted
	c.mu.Unlock()

	// Change nick to OIDC identity
	h.server.handleNICK(c, &Message{Command: "NICK", Params: []string{nick + "_oidc"}})

	c.SendNumeric(RPL_LOGGEDIN, fmt.Sprintf("%s %s :You are now logged in as %s", c.Prefix(), account.Name, account.Name))
	c.SendNumeric(RPL_SASLSUCCESS, ":SASL authentication successful")
	h.server.accountChanged(c)
}

// BuildMessageTags builds IRCv3 tags for an outgoing message
func (h *IRCv3Handler) BuildMessageTags(sender *Client, label string) map[string]string {
	tags := make(map[string]string)

	// Always add msgid and time
	tags["msgid"] = h.msgIDGen.Next()
	tags["time"] = ServerTime()

	// Add label if present
	if label != "" {
		tags["label"] = label
	}

	// Add account tag if sender is logged in
	if sender != nil {
		sender.mu.RLock()
		account := sender.account
		did := sender.did
		sender.mu.RUnlock()

		if account != "" {
			tags["account"] = account
		}
		if did != "" {
			tags["did"] = did
		}
	}

	return tags
}

// SendWithTags sends a message with IRCv3 tags
func (h *IRCv3Handler) SendWithTags(c *Client, tags map[string]string, line string) {
	tagStr := FormatTags(tags)
	c.Send(tagStr + line)
}

// SendEchoMessage echoes a PRIVMSG/NOTICE back to the sender if they have echo-message cap
func (h *IRCv3Handler) SendEchoMessage(c *Client, target, text string, isNotice bool, label string) {
	if !c.hasCap("echo-message") {
		return
	}

	cmd := "PRIVMSG"
	if isNotice {
		cmd = "NOTICE"
	}

	tags := h.BuildMessageTags(c, label)
	line := fmt.Sprintf(":%s %s %s :%s", c.Prefix(), cmd, target, text)
	h.SendWithTags(c, tags, line)
}

// BroadcastWithTags sends a message to all channel members with appropriate tags.
// IMPORTANT: This function must only be called from within a channel event handler,
// where access to ch.members is serialized by the channel's goroutine. Calling from
// outside the channel goroutine would create a data race.
func (h *IRCv3Handler) BroadcastWithTags(ch *Channel, sender *Client, line string, excludeSender bool) {
	// Build base tags (without label, labels are per-request)
	baseTags := h.BuildMessageTags(sender, "")

	for member := range ch.members {
		if excludeSender && member == sender {
			continue
		}

		// Filter tags based on member's capabilities
		memberTags := h.filterTagsForClient(member, baseTags)
		h.SendWithTags(member, memberTags, line)
	}
}

// filterTagsForClient filters tags based on client capabilities.
func (h *IRCv3Handler) filterTagsForClient(c *Client, tags map[string]string) map[string]string {
	result := make(map[string]string)

	for k, v := range tags {
		switch k {
		case "msgid":
			if c.hasCap("message-ids") {
				result[k] = v
			}
		case "time":
			if c.hasCap("server-time") {
				result[k] = v
			}
		case "account":
			if c.hasCap("account-tag") {
				result[k] = v
			}
		case "did":
			if c.hasCap("identity") {
				result[k] = v
			}
		case "batch":
			if c.hasCap("batch") {
				result[k] = v
			}
		case "label":
			if c.hasCap("labeled-response") {
				result[k] = v
			}
		default:
			// Pass through other tags if client supports message-tags
			if c.hasCap("message-tags") {
				result[k] = v
			}
		}
	}

	return result
}

// HandleLabeledRequest extracts label from request and tracks it
func (h *IRCv3Handler) HandleLabeledRequest(c *Client, tags map[string]string) string {
	if !c.hasCap("labeled-response") {
		return ""
	}
	label := tags["label"]
	h.labelTracker.SetLabel(c, label)
	return label
}

// SendACK sends an ACK for commands that produce no other response
func (h *IRCv3Handler) SendACK(c *Client, label string) {
	if label == "" {
		return
	}
	tags := map[string]string{"label": label}
	h.SendWithTags(c, tags, fmt.Sprintf(":%s ACK", h.server.name))
}

// sendStandardReply writes a FAIL, WARN or NOTE (ircv3-standard-replies).
// command is the verb the reply concerns, or "*"; context parameters follow
// the code and the description is always the trailing parameter. They are
// sent whether or not standard-replies was negotiated, as the spec allows.
func (c *Client) sendStandardReply(kind, command, code string, context []string, description string) {
	parts := []string{":" + c.server.name, kind, command, code}
	for _, p := range context {
		if p == "" || strings.ContainsAny(p, " \r\n") || strings.HasPrefix(p, ":") {
			continue // a context parameter cannot be a trailing one
		}
		parts = append(parts, p)
	}
	c.Send(strings.Join(parts, " ") + " :" + description)
}

func (c *Client) sendFail(command, code string, description string, context ...string) {
	c.sendStandardReply("FAIL", command, code, context, description)
}

func (c *Client) sendWarn(command, code string, description string, context ...string) {
	c.sendStandardReply("WARN", command, code, context, description)
}

func (c *Client) sendNote(command, code string, description string, context ...string) {
	c.sendStandardReply("NOTE", command, code, context, description)
}
