package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// MeshIRCd: federated IRC server with JSON-LD S2S, DID identity, and GitHub-based discovery

const (
	serverName      = "meshircd"
	serverVersion   = "0.1.0"
	maxNickLen      = 30
	maxChannelLen   = 50
	maxLineLen      = 512
	// maxClientTagsLen is the most a client may send ahead of the 512-octet
	// message: the tag section, its '@' and its trailing space
	// (ircv3-message-tags "Size limit").
	maxClientTagsLen = 4096
	maxTargets      = 4
	maxIdentitySize = 16384 // 16KB limit for identity JSON documents
)

// Numeric replies
const (
	RPL_WELCOME             = "001"
	RPL_YOURHOST            = "002"
	RPL_CREATED             = "003"
	RPL_MYINFO              = "004"
	RPL_ISUPPORT            = "005"
	ERR_INVALIDCAPCMD       = "410"
	RPL_INVITELIST          = "336"
	RPL_WHOISBOT            = "335"
	RPL_ENDOFINVITELIST     = "337"
	ERR_INPUTTOOLONG        = "417"
	RPL_UMODEIS             = "221"
	RPL_WHOISIDENTITY       = "320" // Used for identity in WHOIS
	RPL_LUSERCLIENT      = "251"
	RPL_LUSEROP          = "252"
	RPL_LUSERUNKNOWN     = "253"
	RPL_LUSERCHANNELS    = "254"
	RPL_LUSERME          = "255"
	RPL_AWAY             = "301"
	RPL_USERHOST         = "302"
	RPL_ISON             = "303"
	RPL_UNAWAY           = "305"
	RPL_NOWAWAY          = "306"
	RPL_WHOISUSER        = "311"
	RPL_WHOISSERVER      = "312"
	RPL_WHOISACCOUNT     = "330"
	RPL_WHOISOPERATOR    = "313"
	RPL_ENDOFWHO         = "315"
	RPL_WHOISIDLE        = "317"
	RPL_ENDOFWHOIS       = "318"
	RPL_WHOISCHANNELS    = "319"
	RPL_LISTSTART             = "321"
	RPL_LIST             = "322"
	RPL_LISTEND          = "323"
	RPL_CHANNELMODEIS    = "324"
	RPL_CREATIONTIME     = "329"
	RPL_NOTOPIC          = "331"
	RPL_TOPIC            = "332"
	RPL_TOPICWHOTIME     = "333"
	RPL_INVITING         = "341"
	RPL_INVEXLIST        = "346"
	RPL_ENDOFINVEXLIST   = "347"
	RPL_EXCEPTLIST       = "348"
	RPL_ENDOFEXCEPTLIST  = "349"
	RPL_VERSION          = "351"
	RPL_WHOREPLY         = "352"
	RPL_NAMREPLY         = "353"
	RPL_ENDOFNAMES       = "366"
	RPL_BANLIST          = "367"
	RPL_ENDOFBANLIST     = "368"
	RPL_MOTD             = "372"
	RPL_MOTDSTART        = "375"
	RPL_ENDOFMOTD        = "376"
	RPL_YOUREOPER        = "381"
	RPL_TIME             = "391"
	ERR_NOSUCHNICK       = "401"
	ERR_NOSUCHSERVER     = "402"
	ERR_NOSUCHCHANNEL    = "403"
	ERR_CANNOTSENDTOCHAN = "404"
	ERR_TOOMANYTARGETS   = "407"
	ERR_NORECIPIENT      = "411"
	ERR_NOTEXTTOSEND     = "412"
	ERR_UNKNOWNCOMMAND   = "421"
	ERR_NOMOTD           = "422"
	ERR_NONICKNAMEGIVEN  = "431"
	ERR_ERRONEUSNICKNAME = "432"
	ERR_NICKNAMEINUSE    = "433"
	ERR_USERNOTINCHANNEL = "441"
	ERR_NOTONCHANNEL     = "442"
	ERR_USERONCHANNEL    = "443"
	ERR_NOTREGISTERED    = "451"
	ERR_NEEDMOREPARAMS   = "461"
	ERR_ALREADYREGISTRED = "462"
	ERR_PASSWDMISMATCH   = "464"
	ERR_CHANNELISFULL    = "471"
	ERR_UNKNOWNMODE      = "472"
	ERR_INVITEONLYCHAN   = "473"
	ERR_BANNEDFROMCHAN   = "474"
	ERR_BADCHANNELKEY    = "475"
	ERR_BADCHANMASK      = "476"
	ERR_CHANOPRIVSNEEDED = "482"
	ERR_NOPRIVILEGES     = "481"
	ERR_UMODEUNKNOWNFLAG = "501"
	ERR_USERSDONTMATCH   = "502"
	// WATCH numerics
	RPL_LOGON          = "600"
	RPL_LOGOFF         = "601"
	RPL_WATCHOFF       = "602"
	RPL_WATCHSTAT      = "603"
	RPL_NOWON          = "604"
	RPL_NOWOFF         = "605"
	RPL_WATCHLIST      = "606"
	RPL_ENDOFWATCHLIST = "607"
	// MONITOR numerics
	RPL_MONONLINE      = "730"
	RPL_MONOFFLINE     = "731"
	RPL_MONLIST        = "732"
	RPL_ENDOFMONLIST   = "733"
	ERR_MONLISTFULL    = "734"
)

// Message represents a parsed IRC message
type Message struct {
	Prefix  string
	Command string
	Params  []string
	Tags    map[string]string // IRCv3 tags as the client sent them; nil if none
	lines   []mlLine          // set when the message came as a draft/multiline batch
}

func (m *Message) Trailing() string {
	if len(m.Params) > 0 {
		return m.Params[len(m.Params)-1]
	}
	return ""
}

func parseMessage(line string) *Message {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil
	}

	msg := &Message{}
	if line[0] == ':' {
		idx := strings.Index(line, " ")
		if idx == -1 {
			return nil
		}
		msg.Prefix = line[1:idx]
		line = line[idx+1:]
	}

	if idx := strings.Index(line, " :"); idx != -1 {
		trailing := line[idx+2:]
		line = line[:idx]
		msg.Params = strings.Fields(line)
		msg.Params = append(msg.Params, trailing)
	} else {
		msg.Params = strings.Fields(line)
	}

	if len(msg.Params) == 0 {
		return nil
	}
	msg.Command = strings.ToUpper(msg.Params[0])
	msg.Params = msg.Params[1:]
	return msg
}

// Client represents a connected IRC client
// nextClientID numbers connections, for identities that must not be a nick.
var nextClientID atomic.Uint64

type Client struct {
	id         uint64 // unique per connection, never reused
	conn       net.Conn
	server     *Server
	send       chan string
	sendOnce   sync.Once // ensures send channel is closed exactly once
	nick       string
	user       string
	realname   string
	hostname   string
	registered bool
	away       string
	modes      map[rune]bool
	channels   map[string]*Channel // protected by c.mu
	signon     time.Time
	lastActive time.Time
	mu         sync.RWMutex // protects nick, away, modes, lastActive, account, did, identity, channels
	quit       bool
	capNeg     bool
	caps       map[string]bool
	pass       string // stored during registration
	account    string // logged-in account name
	did               string      // DID (did:key or did:web) if authenticated
	identity          string      // Full JSON-LD identity document (set via METADATA)
	identityVerified  bool        // true only if this server verified the identity proof
	metadata          map[string]string // draft/metadata-2 user keys other than identity
	metaSubs          map[string]bool   // draft/metadata-2 subscribed keys
	noDCC             bool              // a Tor connection: the DCC relay cannot reach it
	realIP            net.IP            // from WEBIRC: the gateway's user's address
	webircInsecure    bool              // from WEBIRC without the secure flag
	seenCommands      int               // lines handled; read loop only
	accept            acceptList        // +g ACCEPT list
	batch             *clientBatch      // open client batch; read loop only
	capture           atomic.Pointer[labelCapture] // set while a labeled command is handled
	sasl              SASLSession // SASL authentication state
	lastChallengeTime time.Time   // rate limiting for IDENTITY CHALLENGE
	monitor           map[string]bool // MONITOR list (lowercase nicks)
	watch             map[string]bool // WATCH list (lowercase nicks)
	floodTokens       float64         // ponytail: token bucket, 5 msg/sec burst 10; only accessed from readLoop
	floodLastTime     time.Time       // only accessed from readLoop
}

func newClient(conn net.Conn, server *Server) *Client {
	// Cloak all users with server name - no IP exposure
	return &Client{
		id:         nextClientID.Add(1),
		conn:       conn,
		server:     server,
		send:       make(chan string, 256),
		hostname:   server.name,
		modes:      make(map[rune]bool),
		channels:   make(map[string]*Channel),
		signon:     time.Now(),
		lastActive: time.Now(),
		caps:       make(map[string]bool),
		monitor:       make(map[string]bool),
		watch:         make(map[string]bool),
		floodTokens:   server.floodBurst, // start with full bucket
		floodLastTime: time.Now(),
	}
}

func (c *Client) Prefix() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return fmt.Sprintf("%s!%s@%s", c.nick, c.user, c.hostname)
}

// Realname and Host may change after registration (SETNAME, CHGHOST), so
// they are read under the lock.
func (c *Client) Realname() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.realname
}

func (c *Client) Host() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.hostname
}

// hasCap reports whether c negotiated the capability. caps can change at any
// time through CAP REQ, and is read from channel goroutines, so it is locked.
func (c *Client) hasCap(name string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.caps[name]
}

func (c *Client) setCap(name string, on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if on {
		c.caps[name] = true
	} else {
		delete(c.caps, name)
	}
}

// capList returns the negotiated capabilities, sorted.
func (c *Client) capList() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]string, 0, len(c.caps))
	for k := range c.caps {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (c *Client) Nick() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.nick
}

func (c *Client) Away() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.away
}

func (c *Client) Account() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.account
}

func (c *Client) DID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.did
}

func (c *Client) Send(line string) {
	if lc := c.capture.Load(); lc != nil && lc.take(line) {
		return // part of a labeled response, written when it is complete
	}
	// The send is non-blocking and made under the read lock, and the channel
	// is closed only under the write lock after quit is set, so a send can
	// never meet a closed channel.
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.quit {
		return
	}
	select {
	case c.send <- line:
	default:
		log.Printf("warning: dropped message to %s (send buffer full)", c.nick)
	}
}

// closeSendChannel marks c as quit and closes its send channel, once.
func (c *Client) closeSendChannel() {
	c.sendOnce.Do(func() {
		c.mu.Lock()
		c.quit = true
		close(c.send)
		c.mu.Unlock()
	})
}

func (c *Client) SendNumeric(numeric, params string) {
	c.mu.RLock()
	nick := c.nick
	c.mu.RUnlock()
	if nick == "" {
		nick = "*"
	}
	c.Send(fmt.Sprintf(":%s %s %s %s", c.server.name, numeric, nick, params))
}

func (c *Client) SendFrom(prefix, cmd string, params ...string) {
	var line string
	if len(params) > 0 {
		last := params[len(params)-1]
		if strings.Contains(last, " ") || strings.HasPrefix(last, ":") || last == "" {
			params[len(params)-1] = ":" + last
		}
		line = fmt.Sprintf(":%s %s %s", prefix, cmd, strings.Join(params, " "))
	} else {
		line = fmt.Sprintf(":%s %s", prefix, cmd)
	}
	c.Send(line)
}

func (c *Client) readLoop() {
	defer c.server.removeClient(c)
	r := bufio.NewReaderSize(c.conn, maxClientTagsLen+maxLineLen)

	for {
		line, tooLong, err := readIRCLine(r)
		if err != nil {
			c.mu.RLock()
			quitting := c.quit // removal set a read deadline to end this loop
			c.mu.RUnlock()
			if err != io.EOF && !quitting {
				log.Printf("read error from %s: %v", c.Nick(), err)
			}
			return
		}
		if tooLong {
			c.SendNumeric(ERR_INPUTTOOLONG, ":Input line was too long")
			continue
		}
		if !utf8.ValidString(line) {
			// UTF8ONLY: nothing that is not UTF-8 is relayed (ircv3-utf8-only).
			cmd := "*"
			if m := ParseMessageWithTags(strings.ToValidUTF8(line, "?")); m != nil && m.Message != nil {
				cmd = strings.ToUpper(m.Command)
			}
			c.sendFail(cmd, "INVALID_UTF8", "Message rejected, your IRC software MUST use UTF-8 encoding on this network")
			continue
		}
		if parsed := ParseMessageWithTags(line); parsed != nil {
			// ponytail: token bucket flood control, 5 msg/sec burst 10
			now := time.Now()
			c.floodTokens += now.Sub(c.floodLastTime).Seconds() * c.server.floodRate
			if c.floodTokens > c.server.floodBurst {
				c.floodTokens = c.server.floodBurst
			}
			c.floodLastTime = now
			if c.floodTokens < 1 {
				continue // drop message
			}
			c.floodTokens--

			c.mu.Lock()
			c.lastActive = time.Now()
			c.mu.Unlock()
			c.server.handleMessageWithTags(c, parsed)
		}
	}
}

// truncateUTF8 cuts s to at most n octets without splitting a code point.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// readIRCLine reads one line ending in LF (a preceding CR is dropped). A line
// whose tag section exceeds maxClientTagsLen, or whose message part exceeds
// maxLineLen, is read to its end and reported as tooLong, so the connection
// survives it.
func readIRCLine(r *bufio.Reader) (line string, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, e := r.ReadSlice('\n')
		if len(buf)+len(chunk) <= maxClientTagsLen+maxLineLen+2 {
			buf = append(buf, chunk...)
		} else {
			tooLong = true
		}
		if e == bufio.ErrBufferFull {
			continue
		}
		if e != nil {
			if e == io.EOF && len(buf) > 0 && !tooLong {
				break // a last line without a terminator
			}
			return "", false, e
		}
		break
	}
	if tooLong {
		return "", true, nil
	}
	line = strings.TrimRight(string(buf), "\r\n")
	msg := line
	if strings.HasPrefix(line, "@") {
		sp := strings.IndexByte(line, ' ')
		if sp < 0 || sp+1 > maxClientTagsLen {
			return "", sp >= 0 || len(line) > maxClientTagsLen, nil
		}
		msg = line[sp+1:]
	}
	if len(msg)+2 > maxLineLen {
		return "", true, nil
	}
	return line, false, nil
}

// writeLoop writes queued lines until the queue is closed, then closes the
// connection, so lines queued before removal (QUIT's ERROR) are delivered.
func (c *Client) writeLoop() {
	defer c.conn.Close()
	for line := range c.send {
		_ = c.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		_, err := fmt.Fprintf(c.conn, "%s\r\n", line)
		if err != nil {
			return
		}
	}
}

// Channel events for the actor model
type chanEvent interface {
	handle(ch *Channel)
}

type evJoin struct {
	client *Client
	key    string
}

type evPart struct {
	client *Client
	reason string
}

type evQuit struct {
	client *Client
	reason string
}

type evMessage struct {
	client     *Client
	cmd        string // PRIVMSG, NOTICE or TAGMSG
	text       string // empty for TAGMSG
	clientTags map[string]string
	lines      []mlLine // a multiline message's lines
	msgID      string // IRCv3 message ID
	time       string // IRCv3 server-time
	account    string // sender account
	did        string // sender DID
}

type evMode struct {
	client  *Client
	modeStr string
	params  []string
}

type evTopic struct {
	client   *Client
	newTopic *string // nil = query
}

type evKick struct {
	client *Client
	target *Client
	reason string
}

type evInvite struct {
	client *Client
	target *Client
}

type evNames struct {
	client *Client
}


type evNickChange struct {
	client  *Client
	oldNick string
	newNick string
}

type evShutdown struct{}


type evMemberModes struct {
	target *Client
	asker  *Client // when set, the reply is "" unless asker may see target there
	reply  chan string // modes or "" if not a member
}

// evMembers asks a channel for its local members.
type evMembers struct {
	reply chan []*Client
}

func (ev evMembers) handle(ch *Channel) {
	out := make([]*Client, 0, len(ch.members))
	for m := range ch.members {
		out = append(out, m)
	}
	ev.reply <- out
}


// Channel represents an IRC channel with its own goroutine
type Channel struct {
	nameP     atomic.Pointer[string] // RENAME changes it; read with Name()
	renamedAt time.Time              // last RENAME, for its cooldown
	topic     string
	topicWho  string
	topicTime time.Time
	created   time.Time
	modes     map[rune]bool
	key       string
	limit     int
	members       map[*Client]string      // client -> modes (o, v)
	remoteMembers map[string]*RemoteUser  // URN -> remote user
	bans          map[string]banEntry
	lists         map[rune]map[string]banEntry // e, I, q; b is bans
	invites   map[string]bool // invited nicks (lowercase)
	events    chan chanEvent
	done      chan struct{} // closed when run() exits
	server    *Server
}

type banEntry struct {
	mask string
	who  string
	when time.Time
}

func newChannel(name string, server *Server) *Channel {
	ch := &Channel{
		created: time.Now(),
		modes:         map[rune]bool{'n': true, 't': true},
		members:       make(map[*Client]string),
		remoteMembers: make(map[string]*RemoteUser),
		bans:          make(map[string]banEntry),
		invites: make(map[string]bool),
		events:  make(chan chanEvent, 256),
		done:    make(chan struct{}),
		server:  server,
	}
	ch.nameP.Store(&name)
	go ch.run()
	return ch
}

func (ch *Channel) run() {
	defer close(ch.done)
	defer func() {
		if r := recover(); r != nil {
			log.Printf("panic in channel %s goroutine: %v", ch.Name(), r)
		}
	}()
	for ev := range ch.events {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("panic handling %T in channel %s: %v", ev, ch.Name(), r)
				}
			}()
			ev.handle(ch)
		}()
		if _, ok := ev.(evShutdown); ok {
			return
		}
	}
}

// trySendChanEvent attempts a non-blocking send to the channel's event queue.
// Returns true if the event was sent, false if the queue was full (event dropped).
func (ch *Channel) trySendChanEvent(ev chanEvent) bool {
	select {
	case ch.events <- ev:
		return true
	default:
		log.Printf("warning: dropped %T event for channel %s (queue full)", ev, ch.Name())
		return false
	}
}

// sendChanEventWithTimeout sends an event and waits for up to timeout.
// Returns true if sent, false if timed out.
func (ch *Channel) sendChanEventWithTimeout(ev chanEvent, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ch.events <- ev:
		return true
	case <-timer.C:
		log.Printf("warning: timed out sending %T event for channel %s", ev, ch.Name())
		return false
	}
}

// Name is the channel's name, safe to read from any goroutine.
func (ch *Channel) Name() string { return *ch.nameP.Load() }

func (ch *Channel) broadcast(line string, exclude *Client) {
	// draft/oper-tag: a line from an operator is tagged for those who asked.
	tagged := ""
	if src := sourceOf(line); src != "" {
		nick, _, _ := strings.Cut(src[1:], "!")
		if from := ch.server.getClient(nick); from != nil && from.hasMode('o') {
			tagged = withTag(line, "draft/oper", "")
		}
	}
	for c := range ch.members {
		if c == exclude {
			continue
		}
		if tagged != "" && c.hasCap("draft/oper-tag") {
			c.Send(tagged)
		} else {
			c.Send(line)
		}
	}
}

// commonMembers returns every local client that shares a channel with c,
// each once, excluding c. Each channel is asked on its own goroutine.
func (s *Server) commonMembers(c *Client) []*Client {
	c.mu.RLock()
	chans := make([]*Channel, 0, len(c.channels))
	for _, ch := range c.channels {
		chans = append(chans, ch)
	}
	c.mu.RUnlock()

	seen := map[*Client]bool{c: true}
	var out []*Client
	for _, ch := range chans {
		reply := make(chan []*Client, 1)
		if !ch.sendChanEventWithTimeout(evMembers{reply: reply}, 2*time.Second) {
			continue
		}
		select {
		case ms := <-reply:
			for _, m := range ms {
				if !seen[m] {
					seen[m] = true
					out = append(out, m)
				}
			}
		case <-time.After(2 * time.Second):
			log.Printf("warning: member list timeout for channel %s", ch.Name())
		}
	}
	return out
}

// notifyCommon sends line to each client sharing a channel with c that
// negotiated capName, or to all of them when capName is "". With self, c
// gets it too when it negotiated capName.
func (s *Server) notifyCommon(c *Client, capName, line string, self bool) {
	common := s.commonMembers(c)
	for _, m := range common {
		if capName == "" || m.hasCap(capName) {
			m.Send(line)
		}
	}
	// extended-monitor: a client monitoring c hears what a channel-sharer
	// would, once, when it negotiated both extended-monitor and capName.
	if capName != "" {
		shared := map[*Client]bool{c: true}
		for _, m := range common {
			shared[m] = true
		}
		for _, m := range s.monitorersOf(c) {
			if !shared[m] && m.hasCap("extended-monitor") && m.hasCap(capName) {
				m.Send(line)
			}
		}
	}
	if self && (capName == "" || c.hasCap(capName)) {
		c.Send(line)
	}
}

// monitorersOf returns the clients whose MONITOR list names c's nick.
func (s *Server) monitorersOf(c *Client) []*Client {
	nick := strings.ToLower(c.Nick())
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*Client
	for _, other := range s.clients {
		if other == c {
			continue
		}
		other.mu.RLock()
		watching := other.monitor[nick]
		other.mu.RUnlock()
		if watching {
			out = append(out, other)
		}
	}
	return out
}

// accountChanged tells clients sharing a channel with c, that negotiated
// account-notify, c's account ("*" when logged out).
func (s *Server) accountChanged(c *Client) {
	if s.accountCloaks {
		if a := c.Account(); a != "" {
			s.setHost(c, s.accountCloak(a))
		}
	}
	acct := c.Account()
	if acct == "" {
		acct = "*"
	}
	s.notifyCommon(c, "account-notify", fmt.Sprintf(":%s ACCOUNT %s", c.Prefix(), acct), false)
}

// inChannel reports whether c is in the named channel, from c's own side, so
// it is safe off the channel's goroutine (unlike Channel.isMember).
func (c *Client) inChannel(name string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.channels[strings.ToLower(name)]
	return ok
}

// recordEvent keeps a channel event (JOIN, PART, QUIT, KICK, TOPIC, MODE,
// NICK) in history, as the line members were sent, for clients with
// draft/event-playback.
func (ch *Channel) recordEvent(line string) {
	prefix, rest, ok := strings.Cut(strings.TrimPrefix(line, ":"), " ")
	if !ok {
		return
	}
	cmd, params, _ := strings.Cut(rest, " ")
	ch.server.history.StoreChannelMessage(StoredMessage{
		MsgID:   ch.server.ircv3.msgIDGen.Next(),
		Time:    time.Now(),
		Prefix:  prefix,
		Command: cmd,
		Target:  ch.Name(),
		Params:  params,
	})
}

// isMember, isOp and isVoice read ch.members, so they may be called only on
// the channel's own goroutine (from an event handler).
func (ch *Channel) isMember(c *Client) bool {
	_, ok := ch.members[c]
	return ok
}

func (ch *Channel) isOp(c *Client) bool {
	return strings.Contains(ch.members[c], "o")
}

func (ch *Channel) isVoice(c *Client) bool {
	m := ch.members[c]
	return strings.Contains(m, "o") || strings.Contains(m, "v")
}

// Event handlers - all run in channel's goroutine, no locks needed

func (ev evJoin) handle(ch *Channel) {
	c := ev.client

	if ch.isMember(c) {
		return
	}

	// check key
	if ch.key != "" && ch.key != ev.key {
		c.SendNumeric(ERR_BADCHANNELKEY, fmt.Sprintf("%s :Cannot join channel (+k)", ch.Name()))
		return
	}

	// check limit
	if ch.limit > 0 && len(ch.members) >= ch.limit {
		c.SendNumeric(ERR_CHANNELISFULL, fmt.Sprintf("%s :Cannot join channel (+l)", ch.Name()))
		return
	}

	// +R, bans and exceptions, +i and invite exceptions
	if num, why, ok := ch.mayJoin(c); !ok {
		c.SendNumeric(num, fmt.Sprintf("%s :%s", ch.Name(), why))
		return
	}

	// first user gets op
	if len(ch.members) == 0 {
		ch.members[c] = "o"
	} else {
		ch.members[c] = ""
	}
	delete(ch.invites, strings.ToLower(c.Nick()))

	// update client's channel list
	c.mu.Lock()
	c.channels[strings.ToLower(ch.Name())] = ch
	c.mu.Unlock()

	// broadcast join with appropriate format per-client
	c.mu.RLock()
	account := c.account
	did := c.did
	c.mu.RUnlock()
	if account == "" {
		account = "*"
	}

	for member := range ch.members {
		var joinMsg string
		if member.hasCap("extended-join") {
			// extended-join: JOIN #channel account :realname
			joinMsg = fmt.Sprintf(":%s JOIN %s %s :%s", c.Prefix(), ch.Name(), account, c.Realname())
		} else {
			joinMsg = fmt.Sprintf(":%s JOIN %s", c.Prefix(), ch.Name())
		}
		// Add DID tag for clients with identity cap
		if member.hasCap("identity") && did != "" {
			joinMsg = fmt.Sprintf("@did=%s %s", escapeTagValue(did), joinMsg)
		}
		member.Send(joinMsg)
	}

	ch.recordEvent(fmt.Sprintf(":%s JOIN %s", c.Prefix(), ch.Name()))

	// send topic
	if ch.topic != "" {
		c.SendNumeric(RPL_TOPIC, fmt.Sprintf("%s :%s", ch.Name(), ch.topic))
		c.SendNumeric(RPL_TOPICWHOTIME, fmt.Sprintf("%s %s %d", ch.Name(), ch.topicWho, ch.topicTime.Unix()))
	}

	// draft/read-marker: the marker comes after JOIN and before 366
	if c.hasCap("draft/read-marker") {
		c.Send(ch.server.markReadLine(c, ch.Name()))
	}

	// send names, unless the client asked not to (draft/no-implicit-names)
	if !c.hasCap("draft/no-implicit-names") {
		ev2 := evNames{client: c}
		ev2.handle(ch)
	}

	ch.server.metadataOnJoin(ch, c)

	// Broadcast Join to federation
	if ch.server.federation != nil {
		modes := ch.members[c]
		ch.server.federation.BroadcastJoin(c, ch.Name(), modes)
	}
}

func (ev evPart) handle(ch *Channel) {
	c := ev.client

	if !ch.isMember(c) {
		c.SendNumeric(ERR_NOTONCHANNEL, fmt.Sprintf("%s :You're not on that channel", ch.Name()))
		return
	}

	partMsg := fmt.Sprintf(":%s PART %s", c.Prefix(), ch.Name())
	if ev.reason != "" {
		partMsg += " :" + ev.reason
	}
	ch.broadcast(partMsg, nil)
	ch.recordEvent(partMsg)

	delete(ch.members, c)

	c.mu.Lock()
	delete(c.channels, strings.ToLower(ch.Name()))
	c.mu.Unlock()

	// Broadcast Part to federation
	if ch.server.federation != nil {
		ch.server.federation.BroadcastPart(c, ch.Name(), ev.reason)
	}

	if len(ch.members) == 0 {
		ch.server.removeChannel(ch)
	}
}

func (ev evQuit) handle(ch *Channel) {
	c := ev.client

	if !ch.isMember(c) {
		return
	}

	quitMsg := fmt.Sprintf(":%s QUIT :%s", c.Prefix(), ev.reason)
	ch.broadcast(quitMsg, c)
	ch.recordEvent(quitMsg)

	delete(ch.members, c)

	if len(ch.members) == 0 {
		ch.server.removeChannel(ch)
	}
}

func (ev evMessage) handle(ch *Channel) {
	c := ev.client
	quiet := ev.cmd != "PRIVMSG" // NOTICE and TAGMSG are never answered with an error

	// check if can send
	if ch.modes['n'] && !ch.isMember(c) {
		if !quiet {
			c.SendNumeric(ERR_CANNOTSENDTOCHAN, fmt.Sprintf("%s :Cannot send to channel", ch.Name()))
		}
		return
	}
	if ch.modes['m'] && !ch.isVoice(c) {
		if !quiet {
			c.SendNumeric(ERR_CANNOTSENDTOCHAN, fmt.Sprintf("%s :Cannot send to channel (+m)", ch.Name()))
		}
		return
	}
	if why, ok := ch.maySpeak(c, ev.cmd, ev.text); !ok {
		if !quiet {
			c.SendNumeric(ERR_CANNOTSENDTOCHAN, fmt.Sprintf("%s :%s", ch.Name(), why))
		}
		return
	}
	if ch.modes['c'] {
		ev.text = stripFormatting(ev.text)
		if ev.lines != nil {
			stripped := make([]mlLine, len(ev.lines))
			for i, l := range ev.lines {
				stripped[i] = mlLine{text: stripFormatting(l.text), concat: l.concat}
			}
			ev.lines = stripped
		}
	}

	prefix := c.Prefix()
	for member := range ch.members {
		if member == c && !c.hasCap("echo-message") {
			continue
		}
		if ev.cmd == "TAGMSG" && !member.hasCap("message-tags") {
			continue
		}
		if member != c && member.hasMode('D') {
			continue // deaf
		}
		tags := ch.server.buildMsgTags(member, ev.msgID, ev.time, ev.account, ev.did, ev.clientTags)
		ch.server.sendMessageTo(member, tags, prefix, ev.cmd, ch.Name(), ev.text, ev.lines)
		if member != c && ev.cmd == "PRIVMSG" && ch.server.webpush != nil && mentions(ev.text, member.Nick()) {
			ch.server.webpush.pushTo(member.Account(), messageLine(prefix, ev.cmd, ch.Name(), pushText(ev.text)),
				map[string]string{"msgid": ev.msgID, "time": ev.time}, "high")
		}
	}

	if ev.cmd == "TAGMSG" {
		return // client tags are not federated or kept in history
	}

	ch.server.history.StoreChannelMessage(StoredMessage{
		sender:  c,
		MsgID:   ev.msgID,
		Time:    time.Now(),
		Prefix:  c.Prefix(),
		Account: ev.account,
		DID:     ev.did,
		Command: ev.cmd,
		Target:  ch.Name(),
		Text:    ev.text,
		Lines:   ev.lines,
	})

	// Broadcast to federation, a line per message: a line feed must never
	// reach a peer inside one.
	if ch.server.federation != nil {
		for _, text := range fallbackTexts(ev.text, ev.lines) {
			if ev.cmd == "NOTICE" {
				ch.server.federation.BroadcastNotice(c, MakeChannelURN(ch.Name()), "", text)
			} else {
				ch.server.federation.BroadcastChannelMessage(c, ch.Name(), text)
			}
		}
	}
}

// messageLine formats a PRIVMSG/NOTICE (with its text as the trailing
// parameter) or a TAGMSG (with none).
func messageLine(prefix, cmd, target, text string) string {
	if cmd == "TAGMSG" {
		return fmt.Sprintf(":%s TAGMSG %s", prefix, target)
	}
	return fmt.Sprintf(":%s %s %s :%s", prefix, cmd, target, text)
}

func (ev evMode) handle(ch *Channel) {
	c := ev.client

	// Treat empty mode string or just +/- (no actual mode letters) as a query
	// Also treat list modes (b, e, I) without params as queries
	isQuery := true
	for _, m := range ev.modeStr {
		if m != '+' && m != '-' {
			isQuery = false
			break
		}
	}
	// Check for list mode queries: "b", "e", "I" with no parameters
	isListQuery := false
	if len(ev.params) == 0 {
		listOnly := true
		for _, m := range ev.modeStr {
			if _, isList := listModes[m]; !isList && m != '+' && m != '-' {
				listOnly = false
				break
			}
		}
		if listOnly && ev.modeStr != "" {
			isListQuery = true
		}
	}
	if isQuery {
		// query
		var modes string
		var args []string
		for m := range ch.modes {
			modes += string(m)
		}
		if ch.key != "" {
			modes += "k"
			if ch.isMember(c) {
				args = append(args, ch.key)
			}
		}
		if ch.limit > 0 {
			modes += "l"
			args = append(args, fmt.Sprintf("%d", ch.limit))
		}
		if modes == "" {
			modes = "+"
		} else {
			modes = "+" + modes
		}
		c.SendNumeric(RPL_CHANNELMODEIS, fmt.Sprintf("%s %s %s", ch.Name(), modes, strings.Join(args, " ")))
		c.SendNumeric(RPL_CREATIONTIME, fmt.Sprintf("%s %d", ch.Name(), ch.created.Unix()))
		return
	}

	// List mode queries (b, e, I, q without params): anyone may ask.
	if isListQuery {
		for _, m := range ev.modeStr {
			if _, isList := listModes[m]; isList {
				ch.sendList(c, m)
			}
		}
		return
	}

	if !ch.isOp(c) {
		c.SendNumeric(ERR_CHANOPRIVSNEEDED, fmt.Sprintf("%s :You're not channel operator", ch.Name()))
		return
	}

	params := ev.params
	paramIdx := 0
	add := true
	var changes []string
	var changeParams []string

	for _, m := range ev.modeStr {
		switch m {
		case '+':
			add = true
		case '-':
			add = false
		case 'o', 'v':
			if paramIdx >= len(params) {
				continue
			}
			target := ch.server.getClient(params[paramIdx])
			paramIdx++
			if target == nil {
				c.SendNumeric(ERR_NOSUCHNICK, fmt.Sprintf("%s :No such nick/channel", params[paramIdx-1]))
				continue
			}
			if !ch.isMember(target) {
				c.SendNumeric(ERR_USERNOTINCHANNEL, fmt.Sprintf("%s %s :They aren't on that channel", target.Nick(), ch.Name()))
				continue
			}
			modes := ch.members[target]
			if add {
				if !strings.ContainsRune(modes, m) {
					ch.members[target] = modes + string(m)
					changes = append(changes, "+"+string(m))
					changeParams = append(changeParams, target.Nick())
				}
			} else {
				if strings.ContainsRune(modes, m) {
					ch.members[target] = strings.Replace(modes, string(m), "", 1)
					changes = append(changes, "-"+string(m))
					changeParams = append(changeParams, target.Nick())
				}
			}
		case 'b', 'e', 'I', 'q':
			if paramIdx >= len(params) {
				ch.sendList(c, m)
				continue
			}
			mask := params[paramIdx]
			paramIdx++
			if ch.editList(c, m, mask, add) {
				sign := "-"
				if add {
					sign = "+"
				}
				changes = append(changes, sign+string(m))
				changeParams = append(changeParams, mask)
			}
		case 'k':
			if add {
				if paramIdx >= len(params) {
					continue
				}
				ch.key = params[paramIdx]
				paramIdx++
				changes = append(changes, "+k")
				changeParams = append(changeParams, ch.key)
			} else {
				ch.key = ""
				changes = append(changes, "-k")
				changeParams = append(changeParams, "*")
			}
		case 'l':
			if add {
				if paramIdx >= len(params) {
					c.SendNumeric(ERR_NEEDMOREPARAMS, "MODE +l :Not enough parameters")
					continue
				}
				limit, err := strconv.Atoi(params[paramIdx])
				paramIdx++
				if err != nil || limit <= 0 {
					c.sendFail("MODE", "INVALID_VALUE", "Invalid limit value", "l")
					continue
				}
				ch.limit = limit
				changes = append(changes, "+l")
				changeParams = append(changeParams, fmt.Sprintf("%d", limit))
			} else {
				ch.limit = 0
				changes = append(changes, "-l")
			}
		case 'i', 'm', 'n', 'p', 's', 't', 'C', 'c', 'R', 'M', 'T':
			if add {
				if !ch.modes[m] {
					ch.modes[m] = true
					changes = append(changes, "+"+string(m))
				}
			} else {
				if ch.modes[m] {
					delete(ch.modes, m)
					changes = append(changes, "-"+string(m))
				}
			}
		default:
			c.SendNumeric(ERR_UNKNOWNMODE, fmt.Sprintf("%c :is unknown mode char to me", m))
		}
	}

	if len(changes) > 0 {
		var modeChange string
		currentDir := ""
		for _, change := range changes {
			dir := string(change[0])
			mode := change[1:]
			if dir != currentDir {
				modeChange += dir
				currentDir = dir
			}
			modeChange += mode
		}
		// Pre-allocate with exact capacity to avoid potential backing array sharing
		allParams := make([]string, 0, 2+len(changeParams))
		allParams = append(allParams, ch.Name(), modeChange)
		allParams = append(allParams, changeParams...)
		line := fmt.Sprintf(":%s MODE %s", c.Prefix(), strings.Join(allParams, " "))
		ch.broadcast(line, nil)
		ch.recordEvent(line)

		// Broadcast Mode to federation
		if ch.server.federation != nil {
			modeWithParams := modeChange
			if len(changeParams) > 0 {
				modeWithParams += " " + strings.Join(changeParams, " ")
			}
			ch.server.federation.BroadcastMode(c, ch.Name(), modeWithParams)
		}
	}
}

func (ev evTopic) handle(ch *Channel) {
	c := ev.client

	if ev.newTopic == nil {
		// query
		if ch.topic == "" {
			c.SendNumeric(RPL_NOTOPIC, fmt.Sprintf("%s :No topic is set", ch.Name()))
		} else {
			c.SendNumeric(RPL_TOPIC, fmt.Sprintf("%s :%s", ch.Name(), ch.topic))
			c.SendNumeric(RPL_TOPICWHOTIME, fmt.Sprintf("%s %s %d", ch.Name(), ch.topicWho, ch.topicTime.Unix()))
		}
		return
	}

	if !ch.isMember(c) {
		c.SendNumeric(ERR_NOTONCHANNEL, fmt.Sprintf("%s :You're not on that channel", ch.Name()))
		return
	}

	if ch.modes['t'] && !ch.isOp(c) {
		c.SendNumeric(ERR_CHANOPRIVSNEEDED, fmt.Sprintf("%s :You're not channel operator", ch.Name()))
		return
	}

	// Enforce TOPICLEN limit (390 as advertised in ISUPPORT)
	const maxTopicLen = 390
	topic := *ev.newTopic
	if len(topic) > maxTopicLen {
		topic = truncateUTF8(topic, maxTopicLen)
	}

	ch.topic = topic
	ch.topicWho = c.Prefix()
	ch.topicTime = time.Now()

	topicMsg := fmt.Sprintf(":%s TOPIC %s :%s", c.Prefix(), ch.Name(), ch.topic)
	ch.broadcast(topicMsg, nil)
	ch.recordEvent(topicMsg)

	// Broadcast Topic to federation
	if ch.server.federation != nil {
		ch.server.federation.BroadcastTopic(c, ch.Name(), ch.topic)
	}
}

func (ev evKick) handle(ch *Channel) {
	c := ev.client

	if !ch.isOp(c) {
		c.SendNumeric(ERR_CHANOPRIVSNEEDED, fmt.Sprintf("%s :You're not channel operator", ch.Name()))
		return
	}

	if !ch.isMember(ev.target) {
		c.SendNumeric(ERR_USERNOTINCHANNEL, fmt.Sprintf("%s %s :They aren't on that channel", ev.target.Nick(), ch.Name()))
		return
	}

	kickMsg := fmt.Sprintf(":%s KICK %s %s :%s", c.Prefix(), ch.Name(), ev.target.Nick(), ev.reason)
	ch.broadcast(kickMsg, nil)
	ch.recordEvent(kickMsg)

	delete(ch.members, ev.target)

	ev.target.mu.Lock()
	delete(ev.target.channels, strings.ToLower(ch.Name()))
	ev.target.mu.Unlock()

	// Broadcast Kick to federation
	if ch.server.federation != nil {
		ch.server.federation.BroadcastKick(c, ev.target, ch.Name(), ev.reason)
	}

	if len(ch.members) == 0 {
		ch.server.removeChannel(ch)
	}
}

func (ev evInvite) handle(ch *Channel) {
	c := ev.client

	if !ch.isMember(c) {
		c.SendNumeric(ERR_NOTONCHANNEL, fmt.Sprintf("%s :You're not on that channel", ch.Name()))
		return
	}

	if ch.modes['i'] && !ch.isOp(c) {
		c.SendNumeric(ERR_CHANOPRIVSNEEDED, fmt.Sprintf("%s :You're not channel operator", ch.Name()))
		return
	}

	if ch.isMember(ev.target) {
		c.SendNumeric(ERR_USERONCHANNEL, fmt.Sprintf("%s %s :is already on channel", ev.target.Nick(), ch.Name()))
		return
	}

	ch.invites[strings.ToLower(ev.target.Nick())] = true

	c.SendNumeric(RPL_INVITING, fmt.Sprintf("%s %s", ev.target.Nick(), ch.Name()))
	ev.target.SendFrom(c.Prefix(), "INVITE", ev.target.Nick(), ch.Name())
	ch.server.webpush.pushTo(ev.target.Account(), fmt.Sprintf(":%s INVITE %s %s", c.Prefix(), ev.target.Nick(), ch.Name()), nil, "high")

	// invite-notify: the other members see it, only the ops when +i, since
	// on an invite-only channel an invite is an op's business.
	line := fmt.Sprintf(":%s INVITE %s %s", c.Prefix(), ev.target.Nick(), ch.Name())
	for m := range ch.members {
		if m == c || m == ev.target || !m.hasCap("invite-notify") {
			continue
		}
		if ch.modes['i'] && !ch.isOp(m) {
			continue
		}
		m.Send(line)
	}

	if away := ev.target.Away(); away != "" {
		c.SendNumeric(RPL_AWAY, fmt.Sprintf("%s :%s", ev.target.Nick(), away))
	}
}

func (ev evNames) handle(ch *Channel) {
	c := ev.client
	multi := c.hasCap("multi-prefix")
	userhost := c.hasCap("userhost-in-names")
	inside := ch.isMember(c) || c.hasMode('o')
	if ch.modes['s'] && !inside {
		// A secret channel is not shown to a non-member: only the end.
		c.SendNumeric(RPL_ENDOFNAMES, fmt.Sprintf("%s :End of NAMES list", ch.Name()))
		return
	}

	var names []string
	// Federated members, from other servers, are listed with the rest.
	for _, ru := range ch.remoteMembers {
		if userhost {
			names = append(names, ru.Prefix())
		} else {
			names = append(names, ru.Nick)
		}
	}
	for member, modes := range ch.members {
		if !inside && member.hasMode('i') {
			continue
		}
		entry := member.Nick()
		if userhost {
			entry = member.Prefix()
		}
		names = append(names, memberPrefix(modes, multi)+entry)
	}
	sort.Strings(names)

	// The channel's symbol: "@" secret, "*" private, "=" public.
	sym := "="
	if ch.modes['s'] {
		sym = "@"
	} else if ch.modes['p'] {
		sym = "*"
	}
	// Split so each 353 stays inside 512 octets with the server prefix,
	// numeric, nick, symbol and channel ahead of the list.
	room := maxLineLen - 2 - len(ch.server.name) - len(c.Nick()) - len(ch.Name()) - 16
	line := ""
	for _, n := range names {
		if line != "" && len(line)+1+len(n) > room {
			c.SendNumeric(RPL_NAMREPLY, fmt.Sprintf("%s %s :%s", sym, ch.Name(), line))
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += n
	}
	if line != "" {
		c.SendNumeric(RPL_NAMREPLY, fmt.Sprintf("%s %s :%s", sym, ch.Name(), line))
	}
	c.SendNumeric(RPL_ENDOFNAMES, fmt.Sprintf("%s :End of NAMES list", ch.Name()))
}

// memberPrefix is a member's NAMES/WHO prefix: the highest of @ and +, or
// every one held when the client negotiated multi-prefix.
func memberPrefix(modes string, multi bool) string {
	p := ""
	if strings.Contains(modes, "o") {
		p += "@"
	}
	if strings.Contains(modes, "v") {
		p += "+"
	}
	if !multi && len(p) > 1 {
		p = p[:1]
	}
	return p
}


func (ev evNickChange) handle(ch *Channel) {
	ch.recordEvent(fmt.Sprintf(":%s!%s@%s NICK %s", ev.oldNick, ev.client.user, ev.client.Host(), ev.newNick))
	// update invite list if old nick was invited
	oldLower := strings.ToLower(ev.oldNick)
	newLower := strings.ToLower(ev.newNick)
	if ch.invites[oldLower] {
		delete(ch.invites, oldLower)
		ch.invites[newLower] = true
	}

}


func (ev evMemberModes) handle(ch *Channel) {
	modes, member := ch.members[ev.target]
	if member && ev.asker != nil && ev.asker != ev.target && !ev.asker.hasMode('o') && !ch.isMember(ev.asker) {
		// A secret channel is not shown to a non-member; nor is any
		// channel of a +I user.
		if ch.modes['s'] || ev.target.hasMode('I') {
			member = false
		}
	}
	if !member {
		ev.reply <- ""
		return
	}
	ev.reply <- "=" + modes // "=" marks membership even with no modes
}


func (ev evShutdown) handle(ch *Channel) {
	// channel is being destroyed, nothing to do
}

// PendingChallenge stores an identity challenge awaiting proof
type PendingChallenge struct {
	Challenge string
	Expires   time.Time
}

// ChallengeStore manages pending identity challenges
type ChallengeStore struct {
	mu         sync.RWMutex
	challenges map[*Client]*PendingChallenge
}

func newChallengeStore() *ChallengeStore {
	return &ChallengeStore{
		challenges: make(map[*Client]*PendingChallenge),
	}
}

func (cs *ChallengeStore) Set(c *Client, challenge string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	// Sweep expired entries if map is large to prevent unbounded growth
	if len(cs.challenges) > 100 {
		now := time.Now()
		for k, v := range cs.challenges {
			if now.After(v.Expires) {
				delete(cs.challenges, k)
			}
		}
	}
	cs.challenges[c] = &PendingChallenge{
		Challenge: challenge,
		Expires:   time.Now().Add(5 * time.Minute),
	}
}

func (cs *ChallengeStore) Get(c *Client) string {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if pc, ok := cs.challenges[c]; ok {
		if time.Now().Before(pc.Expires) {
			return pc.Challenge
		}
		// Clean up expired entry
		delete(cs.challenges, c)
	}
	return ""
}

func (cs *ChallengeStore) Clear(c *Client) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	delete(cs.challenges, c)
}

// Server holds all state
type Server struct {
	name        string
	network     string
	created     time.Time
	motd        []string
	clients     map[string]*Client  // lowercase nick -> client
	channels    map[string]*Channel // lowercase name -> channel
	password    string
	operPass    string
	mu          sync.RWMutex
	caps        map[string]string // offered capability -> CAP LS 302 value
	ircv3       *IRCv3Handler
	history     *ChatHistoryStore
	chathistory *ChatHistoryHandler
	federation  *FederationManager
	challenges  *ChallengeStore // pending identity challenges
	readMarkers *ReadMarkers
	chanMeta    *ChannelMetadata
	dcc         *DCCRelay
	whowas      *Whowas
	renamed     renames
	netjoin     netjoins
	webpush     *WebPush // nil when push is off
	filehost    *FileHost // nil when uploads are off
	cmdStats    commandStats
	reload      reloadable
	admin       string // ADMIN's contact line
	webircPassword string // gateways presenting it may send WEBIRC
	stsDuration    int    // sts persistence policy in seconds; -1 offers none
	icon        string // draft/ICON: the network icon's URL

	registrationOpen bool // REGISTER is offered
	accountCloaks    bool // a logged-in user's host becomes <account>.users.<server>
	requireAccount   bool // a client must log in before registration completes
	registerLimit    registerLimiter
	floodRate   float64         // lines/sec refilled per client; floodBurst caps the bucket
	floodBurst  float64
}

func newServer(name, network, password, operPass string) *Server {
	s := &Server{
		name:     name,
		network:  network,
		created:  time.Now(),
		clients:  make(map[string]*Client),
		channels: make(map[string]*Channel),
		password: password,
		operPass: operPass,
		// Every capability offered, with its CAP LS 302 value. A capability
		// belongs here only once the server honours it: one advertised and
		// not honoured is worse than one absent.
		caps: map[string]string{
			"account-tag":       "",
			"away-notify":       "",
			"batch":             "",
			"cap-notify":        "", // the offer never changes at runtime, so there is nothing to notify
			"draft/chathistory": "",
			"draft/channel-rename": "",
			"draft/event-playback": "",
			"draft/message-redaction": "",
			"draft/read-marker": "",
			"draft/metadata-2":  metadataCapValue,
			"draft/multiline":   multilineCapValue,
			"echo-message":      "",
			"extended-join":     "",
			"extended-monitor":  "",
			"draft/oper-tag":    "",
			"draft/extended-isupport": "",
			"chghost":           "",
			"draft/pre-away":    "",
			"draft/no-implicit-names": "",
			"identity":          "",
			"labeled-response":  "",
			"invite-notify":     "",
			"account-notify":    "",
			"message-ids":       "",
			"message-tags":      "",
			"multi-prefix":      "",
			"sasl":              saslMechanisms,
			"server-time":       "",
			"setname":           "",
			"standard-replies":  "",
			"userhost-in-names": "",
		},
		history:    newChatHistoryStore(),
		challenges: newChallengeStore(),
		readMarkers: newReadMarkers(),
		chanMeta:    newChannelMetadata(),
		whowas:      newWhowas(whowasCapacity),
		dcc:         &DCCRelay{mode: dccModeRelay, offers: make(map[int]*dccOffer)},
		registrationOpen: true,
		accountCloaks:    true,
		stsDuration:      -1,
		floodRate:  5,
		floodBurst: 10,
	}
	s.ircv3 = newIRCv3Handler(s)
	s.chathistory = newChatHistoryHandler(s, s.history, s.ircv3)
	return s
}

func (s *Server) getClient(nick string) *Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.clients[strings.ToLower(nick)]
}

func (s *Server) getChannel(name string) *Channel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.channels[strings.ToLower(name)]
}

func (s *Server) getOrCreateChannel(name string) *Channel {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(name)
	if ch, ok := s.channels[key]; ok {
		return ch
	}
	ch := newChannel(name, s)
	s.channels[key] = ch
	return ch
}

func (s *Server) removeChannel(ch *Channel) {
	s.mu.Lock()
	delete(s.channels, strings.ToLower(ch.Name()))
	s.mu.Unlock()
	s.chanMeta.drop(ch.Name())

	// Send shutdown via goroutine to avoid deadlock when called from within
	// the channel's own event handler (e.g., evPart/evQuit when last member leaves).
	// The channel goroutine will process evShutdown and exit, closing ch.done.
	go func() {
		select {
		case ch.events <- evShutdown{}:
			<-ch.done
			close(ch.events)
		case <-ch.done:
			// Channel already shutting down
		}
	}()
}

func (s *Server) removeClient(c *Client) {
	c.mu.Lock()
	if c.quit {
		c.mu.Unlock()
		return
	}
	c.quit = true
	nick := c.nick
	c.mu.Unlock()

	// Clear pending identity challenge to prevent memory leak (ircd-wjir.1/ircd-pycg.2)
	s.challenges.Clear(c)
	s.readMarkers.forget(c)
	if nick != "" && c.registered {
		s.snotice(fmt.Sprintf("Client exiting: %s (%s@%s)", nick, c.user, c.Host()))
	}
	if nick != "" && c.registered {
		s.whowas.record(c, nick)
	}
	s.dcc.dropClient(c)

	// Broadcast UserOffline to federation before removing from server state
	if s.federation != nil && nick != "" {
		s.federation.BroadcastUserOffline(c, "Connection closed")
	}

	// Notify MONITOR/WATCH watchers before removing
	if nick != "" {
		s.notifyWatchers(c, false)
	}

	s.mu.Lock()
	delete(s.clients, strings.ToLower(nick))
	s.mu.Unlock()

	c.mu.Lock()
	chans := make([]*Channel, 0, len(c.channels))
	for _, ch := range c.channels {
		chans = append(chans, ch)
	}
	c.channels = make(map[string]*Channel)
	c.mu.Unlock()

	// notify all channels - log drops for critical QUIT events
	for _, ch := range chans {
		select {
		case ch.events <- evQuit{client: c, reason: "Connection closed"}:
		default:
			log.Printf("warning: dropped QUIT event for channel %s (queue full)", ch.Name())
		}
	}

	// The write loop drains the queue and then closes the connection; the
	// read deadline ends the read loop now.
	c.closeSendChannel()
	_ = c.conn.SetReadDeadline(time.Now())
}

func (s *Server) handleMessageWithTags(c *Client, parsed *ParsedIRCMessage) {
	if label, ok := labelable(c, parsed.Tags); ok && parsed.Tags["batch"] == "" && parsed.Message.Command != "BATCH" {
		s.handleLabeled(c, parsed.Message, label, func() { s.dispatch(c, parsed) })
		return
	}
	s.dispatch(c, parsed)
}

// dispatch handles one parsed line.
func (s *Server) dispatch(c *Client, parsed *ParsedIRCMessage) {
	parsed.Message.Tags = parsed.Tags
	s.cmdStats.note(parsed.Message.Command, parsed.size)
	if c.registered {
		if parsed.Message.Command == "BATCH" {
			s.handleClientBatch(c, parsed.Message)
			return
		}
		if ref, ok := parsed.Tags["batch"]; ok {
			s.batchLine(c, parsed.Message, ref)
			return
		}
	}
	s.handleMessage(c, parsed.Message)
}

func (s *Server) handleMessage(c *Client, msg *Message) {
	c.seenCommands++
	switch msg.Command {
	case "WEBIRC":
		s.handleWEBIRC(c, msg)
		return
	case "CAP":
		s.handleCAP(c, msg)
		return
	case "PASS":
		s.handlePASS(c, msg)
		return
	case "NICK":
		s.handleNICK(c, msg)
		return
	case "USER":
		s.handleUSER(c, msg)
		return
	case "AUTHENTICATE":
		s.ircv3.HandleAUTHENTICATE(c, msg)
		return
	case "REGISTER":
		s.handleREGISTER(c, msg)
		return
	case "VERIFY":
		s.handleVERIFY(c, msg)
		return
	case "QUIT":
		s.handleQUIT(c, msg)
		return
	case "PING":
		s.handlePING(c, msg)
		return
	case "PONG":
		return
	case "ISUPPORT":
		if c.registered || c.hasCap("draft/extended-isupport") {
			s.sendISupport(c)
			return
		}
	case "AWAY":
		// draft/pre-away: AWAY may come before registration completes.
		if !c.registered && c.hasCap("draft/pre-away") {
			s.handleAWAY(c, msg)
			return
		}
	}

	if !c.registered {
		c.SendNumeric(ERR_NOTREGISTERED, ":You have not registered")
		return
	}

	switch msg.Command {
	case "JOIN":
		s.handleJOIN(c, msg)
	case "PART":
		s.handlePART(c, msg)
	case "PRIVMSG":
		s.handlePRIVMSG(c, msg, "PRIVMSG")
	case "NOTICE":
		s.handlePRIVMSG(c, msg, "NOTICE")
	case "TAGMSG":
		s.handlePRIVMSG(c, msg, "TAGMSG")
	case "MODE":
		s.handleMODE(c, msg)
	case "TOPIC":
		s.handleTOPIC(c, msg)
	case "NAMES":
		s.handleNAMES(c, msg)
	case "LIST":
		s.handleLIST(c, msg)
	case "KICK":
		s.handleKICK(c, msg)
	case "INVITE":
		s.handleINVITE(c, msg)
	case "WHO":
		s.handleWHO(c, msg)
	case "WHOIS":
		s.handleWHOIS(c, msg)
	case "AWAY":
		s.handleAWAY(c, msg)
	case "SETNAME":
		s.handleSETNAME(c, msg)
	case "WHOWAS":
		s.handleWHOWAS(c, msg)
	case "ACCEPT":
		s.handleACCEPT(c, msg)
	case "RENAME":
		s.handleRENAME(c, msg)
	case "WEBPUSH":
		s.handleWEBPUSH(c, msg)
	case "REDACT":
		s.handleREDACT(c, msg)
	case "MARKREAD":
		s.handleMARKREAD(c, msg)
	case "ISON":
		s.handleISON(c, msg)
	case "USERHOST":
		s.handleUSERHOST(c, msg)
	case "LUSERS":
		s.handleLUSERS(c)
	case "MOTD":
		s.sendMOTD(c)
	case "VERSION":
		c.SendNumeric(RPL_VERSION, fmt.Sprintf("%s %s :TLS-only modern IRC", serverVersion, s.name))
		s.sendISupport(c) // Modern: VERSION is followed by the ISUPPORT replies
	case "TIME":
		c.SendNumeric(RPL_TIME, fmt.Sprintf("%s :%s", s.name, time.Now().Format(time.RFC1123)))
	case "OPER":
		s.handleOPER(c, msg)
	case "KILL":
		s.handleKILL(c, msg)
	case "CHATHISTORY":
		s.handleCHATHISTORY(c, msg)
	case "IDENTITY":
		s.handleIDENTITY(c, msg)
	case "METADATA":
		s.handleMETADATA(c, msg)
	case "MONITOR":
		s.handleMONITOR(c, msg)
	case "WATCH":
		s.handleWATCH(c, msg)
	default:
		if !s.serverVerb(c, msg) {
			c.SendNumeric(ERR_UNKNOWNCOMMAND, fmt.Sprintf("%s :Unknown command", msg.Command))
		}
	}
}

// offeredCaps is s.caps plus those that depend on configuration.
func (s *Server) offeredCaps(c *Client) map[string]string {
	out := make(map[string]string, len(s.caps)+2)
	for k, v := range s.caps {
		out[k] = v
	}
	if s.registrationOpen {
		out["draft/account-registration"] = registrationCapValue
	}
	if s.requireAccount {
		out["soju.im/account-required"] = ""
	}
	if s.webpush != nil {
		out["soju.im/webpush"] = ""
	}
	// sts: every listener but Tor's is TLS, so only the persistence policy
	// is offered. A Tor client must not be told to leave Tor for a port.
	if s.stsDuration >= 0 && !c.noDCC {
		out["sts"] = fmt.Sprintf("duration=%d", s.stsDuration)
	}
	return out
}

// capLSChunk bounds the capability list on one CAP LS line, so the whole
// line stays inside 512 octets with the prefix, nick and the "*" marker.
const capLSChunk = 400

func (s *Server) handleCAP(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "CAP :Not enough parameters")
		return
	}
	nick := c.Nick()
	if nick == "" {
		nick = "*"
	}

	subcmd := strings.ToUpper(msg.Params[0])
	switch subcmd {
	case "LS":
		if !c.registered {
			c.capNeg = true
		}
		version := 0
		if len(msg.Params) > 1 {
			version, _ = strconv.Atoi(msg.Params[1])
		}
		if version >= 302 {
			// cap-notify is implicitly enabled for a 302 client.
			c.setCap("cap-notify", true)
		}
		var caps []string
		for name, value := range s.offeredCaps(c) {
			if version >= 302 && value != "" {
				caps = append(caps, name+"="+value)
			} else {
				caps = append(caps, name)
			}
		}
		sort.Strings(caps)
		s.sendCapList(c, nick, "LS", caps, version >= 302)

	case "LIST":
		s.sendCapList(c, nick, "LIST", c.capList(), true)

	case "REQ":
		if len(msg.Params) < 2 {
			c.SendNumeric(ERR_NEEDMOREPARAMS, "CAP :Not enough parameters")
			return
		}
		if !c.registered {
			c.capNeg = true
		}
		requested := strings.Fields(msg.Params[len(msg.Params)-1])
		// A request is atomic: one unknown capability refuses the whole set.
		for _, cp := range requested {
			// sts is advertised, never requested (ircv3-sts).
			if _, ok := s.offeredCaps(c)[strings.TrimPrefix(cp, "-")]; !ok || cp == "-" || strings.TrimPrefix(cp, "-") == "sts" {
				c.Send(fmt.Sprintf(":%s CAP %s NAK :%s", s.name, nick, msg.Params[len(msg.Params)-1]))
				return
			}
		}
		for _, cp := range requested {
			if strings.HasPrefix(cp, "-") {
				c.setCap(cp[1:], false)
			} else {
				c.setCap(cp, true)
			}
		}
		c.Send(fmt.Sprintf(":%s CAP %s ACK :%s", s.name, nick, strings.Join(requested, " ")))

	case "END":
		if c.registered {
			return
		}
		c.capNeg = false
		s.tryRegister(c)

	default:
		c.SendNumeric(ERR_INVALIDCAPCMD, fmt.Sprintf("%s :Invalid CAP subcommand", msg.Params[0]))
	}
}

// sendCapList writes caps as one or more CAP lines; with multiline (302) every
// line but the last carries the "*" continuation marker.
func (s *Server) sendCapList(c *Client, nick, sub string, caps []string, multiline bool) {
	var lines []string
	cur := ""
	for _, cp := range caps {
		if cur != "" && len(cur)+1+len(cp) > capLSChunk && multiline {
			lines = append(lines, cur)
			cur = ""
		}
		if cur != "" {
			cur += " "
		}
		cur += cp
	}
	lines = append(lines, cur)
	for i, l := range lines {
		if i < len(lines)-1 {
			c.Send(fmt.Sprintf(":%s CAP %s %s * :%s", s.name, nick, sub, l))
		} else {
			c.Send(fmt.Sprintf(":%s CAP %s %s :%s", s.name, nick, sub, l))
		}
	}
}

func (s *Server) handlePASS(c *Client, msg *Message) {
	if c.registered {
		c.SendNumeric(ERR_ALREADYREGISTRED, ":You may not reregister")
		return
	}
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "PASS :Not enough parameters")
		return
	}
	c.pass = msg.Params[0]
}

func (s *Server) handleNICK(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NONICKNAMEGIVEN, ":No nickname given")
		return
	}

	nick := msg.Params[0]
	if len(nick) > maxNickLen {
		nick = nick[:maxNickLen]
	}
	if !isValidNick(nick) {
		c.SendNumeric(ERR_ERRONEUSNICKNAME, fmt.Sprintf("%s :Erroneous nickname", nick))
		return
	}

	s.mu.Lock()
	existing := s.clients[strings.ToLower(nick)]
	if existing != nil && existing != c {
		s.mu.Unlock()
		c.SendNumeric(ERR_NICKNAMEINUSE, fmt.Sprintf("%s :Nickname is already in use", nick))
		return
	}

	c.mu.Lock()
	oldNick := c.nick
	c.nick = nick
	c.mu.Unlock()

	if oldNick != "" {
		delete(s.clients, strings.ToLower(oldNick))
	}
	s.clients[strings.ToLower(nick)] = c
	s.mu.Unlock()

	// get channels for nick change broadcast
	c.mu.RLock()
	chans := make([]*Channel, 0, len(c.channels))
	for _, ch := range c.channels {
		chans = append(chans, ch)
	}
	c.mu.RUnlock()

	if c.registered && oldNick != nick {
		s.whowas.record(c, oldNick)
		if !strings.EqualFold(oldNick, nick) {
			s.notifyWatchersOf(c, oldNick, false)
			s.notifyWatchersOf(c, nick, true)
		}
		// notify the client and everyone sharing a channel, once each
		s.notifyCommon(c, "", fmt.Sprintf(":%s!%s@%s NICK %s", oldNick, c.user, c.Host(), nick), true)

		// notify all channels - log drops for critical NICK events
		for _, ch := range chans {
			select {
			case ch.events <- evNickChange{client: c, oldNick: oldNick, newNick: nick}:
			default:
				log.Printf("warning: dropped NICK event for channel %s (queue full)", ch.Name())
			}
		}

		// Broadcast NickChange to federation
		if s.federation != nil {
			s.federation.BroadcastNickChange(c, oldNick, nick)
		}
	}

	if !c.registered {
		s.tryRegister(c)
	}
}

func (s *Server) handleUSER(c *Client, msg *Message) {
	if c.registered {
		c.SendNumeric(ERR_ALREADYREGISTRED, ":You may not reregister")
		return
	}
	if len(msg.Params) < 4 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "USER :Not enough parameters")
		return
	}

	c.user = msg.Params[0]
	c.mu.Lock()
	c.realname = msg.Trailing()
	c.mu.Unlock()

	// check password with constant-time comparison
	if s.password != "" && subtle.ConstantTimeCompare([]byte(c.pass), []byte(s.password)) != 1 {
		c.SendNumeric(ERR_PASSWDMISMATCH, ":Password incorrect")
		s.removeClient(c)
		return
	}

	s.tryRegister(c)
}

func (s *Server) tryRegister(c *Client) {
	c.mu.RLock()
	nick := c.nick
	c.mu.RUnlock()

	if c.registered || c.capNeg || nick == "" || c.user == "" {
		return
	}
	if !s.accountGate(c) {
		return
	}

	c.registered = true
	s.completeRegistration(c)
}

// completeRegistration sends the welcome burst and announces a newly
// registered client. Every way in (TCP, Tor, SSH) ends here.
func (s *Server) completeRegistration(c *Client) {
	c.grantConnectionModes()
	c.SendNumeric(RPL_WELCOME, fmt.Sprintf(":Welcome to the %s IRC Network %s", s.network, c.Prefix()))
	c.SendNumeric(RPL_YOURHOST, fmt.Sprintf(":Your host is %s, running version %s", s.name, serverVersion))
	c.SendNumeric(RPL_CREATED, fmt.Sprintf(":This server was created %s", s.created.Format(time.RFC1123)))
	c.SendNumeric(RPL_MYINFO, fmt.Sprintf("%s %s "+userModesMyInfo+" CIMRTbceiklmnopqstv Ibekloqv", s.name, serverVersion))
	s.sendISupport(c)
	s.handleLUSERS(c)
	s.sendMOTD(c)
	s.metadataOnRegister(c)

	// Broadcast UserOnline to federation
	if s.federation != nil {
		s.federation.BroadcastUserOnline(c)
	}

	// Notify MONITOR/WATCH watchers
	s.notifyWatchers(c, true)
	s.snotice(fmt.Sprintf("Client connecting: %s (%s@%s)", c.Nick(), c.user, c.Host()))

	// Auto-join default channel
	s.handleJOIN(c, &Message{Command: "JOIN", Params: []string{"##"}})
}

func nickOrStar(c *Client) string {
	if n := c.Nick(); n != "" {
		return n
	}
	return "*"
}

// isupportTokens is the 005 offer. Each value must be what the server
// enforces.
func (s *Server) isupportTokens() []string {
	return []string{
		"CASEMAPPING=ascii",
		"CHANTYPES=#",
		"CHANMODES=beIq,k,l,CMRTcimnpst",
		"EXCEPTS=e",
		"INVEX=I",
		"EXTBAN=~,a",
		fmt.Sprintf("MAXLIST=beIq:%d", maxListEntries),
		"NICKLEN=30",
		"CHANNELLEN=50",
		"TOPICLEN=390",
		"PREFIX=(ov)@+",
		"MONITOR=100",
		"WATCH=100",
		"NETWORK=" + s.network,
		fmt.Sprintf("CHATHISTORY=%d", MaxHistoryRequestSize),
		"MSGREFTYPES=timestamp,msgid",
		"UTF8ONLY",
		"BOT=" + string(botMode),
		"CALLERID=g",
		"WHOX",
		"ELIST=CMNTU",
		"SAFELIST",
		"DEAF=D",
		fmt.Sprintf("LINELEN=%d", maxLineLen),
		fmt.Sprintf("NAMELEN=%d", maxRealnameLen),
		fmt.Sprintf("TARGMAX=PRIVMSG:%d,NOTICE:%d,KICK:1,WHOIS:1,JOIN:,PART:", maxTargets, maxTargets),
	}
}

// sendISupport writes the 005 tokens, at most 13 to a line as Modern advises.
func (s *Server) sendISupport(c *Client) {
	toks := s.isupportTokens()
	if s.requireAccount {
		toks = append(toks, "draft/ACCOUNTREQUIRED")
	}
	if s.icon != "" {
		toks = append(toks, "draft/ICON="+s.icon)
	}
	if s.webpush != nil {
		toks = append(toks, "VAPID="+s.webpush.public)
	}
	if s.filehost != nil {
		toks = append(toks, "soju.im/FILEHOST="+s.filehost.publicURL)
	}
	if c.hasCap("draft/extended-isupport") && c.hasCap("batch") {
		id := fmt.Sprintf("isup%d", time.Now().UnixNano())
		c.Send(fmt.Sprintf(":%s BATCH +%s draft/isupport", s.name, id))
		defer c.Send(fmt.Sprintf(":%s BATCH -%s", s.name, id))
		for len(toks) > 0 {
			n := min(len(toks), 13)
			c.Send(fmt.Sprintf("@batch=%s :%s %s %s %s :are supported by this server", id, s.name, RPL_ISUPPORT, nickOrStar(c), strings.Join(toks[:n], " ")))
			toks = toks[n:]
		}
		return
	}
	for len(toks) > 0 {
		n := len(toks)
		if n > 13 {
			n = 13
		}
		c.SendNumeric(RPL_ISUPPORT, strings.Join(toks[:n], " ")+" :are supported by this server")
		toks = toks[n:]
	}
}

// notifyWatchers sends MONITOR/WATCH notifications when a user comes online or goes offline
func (s *Server) notifyWatchers(target *Client, online bool) {
	s.notifyWatchersOf(target, target.Nick(), online)
}

// notifyWatchersOf tells MONITOR and WATCH lists naming nick that target,
// under that nick, came online or went offline. A nick change is the old
// nick going offline and the new one coming online.
func (s *Server) notifyWatchersOf(target *Client, nick string, online bool) {
	lower := strings.ToLower(nick)
	user, host, signon := target.user, target.Host(), target.signon.Unix()

	s.mu.RLock()
	clients := make([]*Client, 0, len(s.clients))
	for _, c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.RUnlock()

	for _, c := range clients {
		if c == target {
			continue
		}
		c.mu.RLock()
		inMonitor := c.monitor[lower]
		inWatch := c.watch[lower]
		c.mu.RUnlock()

		if inMonitor {
			if online {
				c.SendNumeric(RPL_MONONLINE, fmt.Sprintf(":%s!%s@%s", nick, user, host))
			} else {
				c.SendNumeric(RPL_MONOFFLINE, ":"+nick)
			}
		}
		if inWatch {
			if online {
				c.SendNumeric(RPL_LOGON, fmt.Sprintf("%s %s %s %d :logged on", nick, user, host, signon))
			} else {
				c.SendNumeric(RPL_LOGOFF, fmt.Sprintf("%s %s %s %d :logged off", nick, user, host, signon))
			}
		}
	}
}

func (s *Server) handleLUSERS(c *Client) {
	s.mu.RLock()
	users := len(s.clients)
	chans := len(s.channels)
	invisible, opers := 0, 0
	for _, cl := range s.clients {
		if cl.hasMode('i') {
			invisible++
		}
		if cl.hasMode('o') {
			opers++
		}
	}
	s.mu.RUnlock()

	c.SendNumeric(RPL_LUSERCLIENT, fmt.Sprintf(":There are %d users and %d invisible on 1 server", users-invisible, invisible))
	c.SendNumeric(RPL_LUSEROP, fmt.Sprintf("%d :operator(s) online", opers))
	c.SendNumeric(RPL_LUSERCHANNELS, fmt.Sprintf("%d :channels formed", chans))
	c.SendNumeric(RPL_LUSERME, fmt.Sprintf(":I have %d clients and 1 server", users))
}

func (s *Server) sendMOTD(c *Client) {
	// Collect MOTD from network (federation) and local sources
	var networkMOTD []string
	if s.federation != nil && s.federation.discovery != nil {
		networkMOTD = s.federation.discovery.GetMOTD()
	}
	s.mu.RLock()
	localMOTD := s.motd // REHASH replaces the slice under s.mu
	s.mu.RUnlock()

	if len(networkMOTD) == 0 && len(localMOTD) == 0 {
		c.SendNumeric(ERR_NOMOTD, ":MOTD File is missing")
		return
	}

	c.SendNumeric(RPL_MOTDSTART, fmt.Sprintf(":- %s Message of the day -", s.name))

	// Network MOTD first
	for _, line := range networkMOTD {
		c.SendNumeric(RPL_MOTD, ":- "+line)
	}

	// Separator if both exist
	if len(networkMOTD) > 0 && len(localMOTD) > 0 {
		c.SendNumeric(RPL_MOTD, ":- ")
		c.SendNumeric(RPL_MOTD, ":- === Local Server Info ===")
		c.SendNumeric(RPL_MOTD, ":- ")
	}

	// Local MOTD
	for _, line := range localMOTD {
		c.SendNumeric(RPL_MOTD, ":- "+line)
	}

	c.SendNumeric(RPL_ENDOFMOTD, ":End of MOTD command")
}

func (s *Server) handleQUIT(c *Client, msg *Message) {
	reason := "Quit"
	if len(msg.Params) > 0 {
		reason = msg.Trailing()
	}

	c.mu.RLock()
	chans := make([]*Channel, 0, len(c.channels))
	for _, ch := range c.channels {
		chans = append(chans, ch)
	}
	c.mu.RUnlock()

	// notify channels via events
	for _, ch := range chans {
		select {
		case ch.events <- evQuit{client: c, reason: reason}:
		default:
			log.Printf("warning: dropped QUIT event for %s in channel %s (buffer full)", c.Nick(), ch.Name())
		}
	}

	c.Send(fmt.Sprintf("ERROR :Closing Link: %s (%s)", c.Host(), reason))
	s.removeClient(c)
}

func (s *Server) handlePING(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		return
	}
	c.Send(fmt.Sprintf(":%s PONG %s :%s", s.name, s.name, msg.Params[0]))
}

func (s *Server) handleJOIN(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "JOIN :Not enough parameters")
		return
	}

	if msg.Params[0] == "0" {
		// leave all channels
		c.mu.RLock()
		chans := make([]*Channel, 0, len(c.channels))
		for _, ch := range c.channels {
			chans = append(chans, ch)
		}
		c.mu.RUnlock()
		for _, ch := range chans {
			ch.trySendChanEvent(evPart{client: c, reason: "Leaving all channels"})
		}
		return
	}

	channels := strings.Split(msg.Params[0], ",")
	var keys []string
	if len(msg.Params) > 1 {
		keys = strings.Split(msg.Params[1], ",")
	}

	for i, name := range channels {
		if !isValidChannel(name) {
			c.SendNumeric(ERR_BADCHANMASK, fmt.Sprintf("%s :Bad Channel Mask", name))
			continue
		}
		if s.getChannel(name) == nil {
			if to, ok := s.renamed.lookup(name); ok {
				c.sendFail("JOIN", "CHANNEL_RENAMED", "The channel has been renamed", name, to)
				continue
			}
		}
		var key string
		if i < len(keys) {
			key = keys[i]
		}
		ch := s.getOrCreateChannel(name)
		ch.trySendChanEvent(evJoin{client: c, key: key})
	}
}

func (s *Server) handlePART(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "PART :Not enough parameters")
		return
	}

	reason := ""
	if len(msg.Params) > 1 {
		reason = msg.Trailing()
	}

	for _, name := range strings.Split(msg.Params[0], ",") {
		ch := s.getChannel(name)
		if ch == nil {
			c.SendNumeric(ERR_NOSUCHCHANNEL, fmt.Sprintf("%s :No such channel", name))
			continue
		}
		ch.trySendChanEvent(evPart{client: c, reason: reason})
	}
}

// clientOnlyTags returns the client-only tags ("+"-prefixed) of a message,
// which are relayed to recipients that negotiated message-tags. Every other
// tag a client sends is the server's to set, and is dropped.
func clientOnlyTags(tags map[string]string) map[string]string {
	var out map[string]string
	for k, v := range tags {
		if len(k) < 2 || k[0] != '+' || !validTagKey(k[1:]) {
			continue
		}
		if out == nil {
			out = make(map[string]string)
		}
		out[k] = v
	}
	return out
}

// validTagKey reports whether k is a tag key without its client prefix:
// an optional vendor and "/", then letters, digits and hyphens.
func validTagKey(k string) bool {
	if k == "" {
		return false
	}
	name := k
	if i := strings.LastIndexByte(k, '/'); i >= 0 {
		if i == 0 || i == len(k)-1 {
			return false
		}
		name = k[i+1:]
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// handlePRIVMSG handles PRIVMSG, NOTICE and TAGMSG, which differ only in
// whether text is carried and whether errors are reported.
func (s *Server) handlePRIVMSG(c *Client, msg *Message, cmd string) {
	quiet := cmd != "PRIVMSG"
	isTag := cmd == "TAGMSG"

	if len(msg.Params) == 0 {
		if !quiet {
			c.SendNumeric(ERR_NORECIPIENT, fmt.Sprintf(":No recipient given (%s)", cmd))
		}
		return
	}
	if !isTag && len(msg.Params) < 2 {
		if !quiet {
			c.SendNumeric(ERR_NOTEXTTOSEND, ":No text to send")
		}
		return
	}

	targets := strings.Split(msg.Params[0], ",")
	text := ""
	if !isTag {
		text = msg.Trailing()
	}
	clientTags := clientOnlyTags(msg.Tags)
	if isTag && len(clientTags) == 0 {
		return // a TAGMSG with nothing to carry
	}
	if c.isBot() || c.hasMode('o') {
		// Server-set tags that ride with the client tags: bot (to message-tags
		// recipients) and draft/oper (to draft/oper-tag ones).
		merged := map[string]string{}
		for k, v := range clientTags {
			merged[k] = v
		}
		if c.isBot() {
			merged["bot"] = ""
		}
		if c.hasMode('o') {
			merged["draft/oper"] = ""
		}
		clientTags = merged
	}

	if len(targets) > maxTargets {
		c.SendNumeric(ERR_TOOMANYTARGETS, fmt.Sprintf("%s :Too many targets", msg.Params[0]))
		return
	}

	// Generate message tags for this message
	msgID := s.ircv3.msgIDGen.Next()
	serverTime := ServerTime()

	c.mu.RLock()
	account := c.account
	did := c.did
	c.mu.RUnlock()

	echo := func(target string) {
		if c.hasCap("echo-message") && (!isTag || c.hasCap("message-tags")) {
			tags := s.buildMsgTags(c, msgID, serverTime, account, did, clientTags)
			s.sendMessageTo(c, tags, c.Prefix(), cmd, target, text, msg.lines)
		}
	}

	for _, target := range targets {
		if isValidChannel(target) {
			ch := s.getChannel(target)
			if ch == nil {
				if !quiet {
					c.SendNumeric(ERR_NOSUCHCHANNEL, fmt.Sprintf("%s :No such channel", target))
				}
				continue
			}
			if !isTag {
				var deliver bool
				if text, deliver = s.filterDCC(c, nil, target, cmd, text); !deliver {
					continue
				}
			}
			// The channel's goroutine checks the sender may speak, then
			// delivers, echoes and records, so a refused message is neither
			// echoed nor kept.
			ch.trySendChanEvent(evMessage{
				client:     c,
				cmd:        cmd,
				text:       text,
				lines:      msg.lines,
				clientTags: clientTags,
				msgID:      msgID,
				time:       serverTime,
				account:    account,
				did:        did,
			})
			continue
		}

		if strings.EqualFold(target, s.name) {
			if cmd == "PRIVMSG" {
				s.answerServerCTCP(c, text)
			}
			continue
		}

		tgt := s.getClient(target)
		if tgt == nil {
			if s.federation != nil && !isTag {
				if ru := s.federation.GetRemoteUser(target); ru != nil {
					if _, deliver := s.filterDCC(c, nil, target, cmd, text); !deliver {
						continue
					}
					for _, line := range fallbackTexts(text, msg.lines) {
						if cmd == "NOTICE" {
							s.federation.BroadcastNotice(c, "", ru.URN, line)
						} else {
							s.federation.BroadcastPrivateMessage(c, ru.URN, line)
						}
					}
					echo(target)
					continue
				}
			}
			if !quiet {
				c.SendNumeric(ERR_NOSUCHNICK, fmt.Sprintf("%s :No such nick/channel", target))
			}
			continue
		}

		if !s.dmAllowed(c, tgt, text, quiet) {
			continue
		}
		dmText := text
		if !isTag {
			var deliver bool
			if dmText, deliver = s.filterDCC(c, tgt, target, cmd, text); !deliver {
				continue
			}
		}

		if away := tgt.Away(); away != "" && cmd == "PRIVMSG" {
			c.SendNumeric(RPL_AWAY, fmt.Sprintf("%s :%s", tgt.Nick(), away))
		}

		if cmd == "PRIVMSG" && tgt != c {
			s.webpush.pushTo(tgt.Account(), messageLine(c.Prefix(), cmd, tgt.Nick(), pushText(dmText)),
				map[string]string{"msgid": msgID, "time": serverTime}, "high")
		}
		if !isTag || tgt.hasCap("message-tags") {
			tags := s.buildMsgTags(tgt, msgID, serverTime, account, did, clientTags)
			s.sendMessageTo(tgt, tags, c.Prefix(), cmd, tgt.Nick(), dmText, msg.lines)
		}
		echo(target)

		if !isTag {
			s.history.StoreDMMessage(historyID(c), c.Nick(), historyID(tgt), tgt.Nick(), StoredMessage{
				sender:  c,
				MsgID:   msgID,
				Time:    time.Now(),
				Prefix:  c.Prefix(),
				Account: account,
				DID:     did,
				Command: cmd,
				Target:  target,
				Text:    dmText, // as delivered: an original DCC offer names the sender's address
				Lines:   msg.lines,
			})
		}
	}
}

// buildMsgTags creates IRCv3 tags filtered by client capabilities
func (s *Server) buildMsgTags(recipient *Client, msgID, serverTime, account, did string, clientTags map[string]string) map[string]string {
	tags := make(map[string]string)
	if recipient.hasCap("message-tags") {
		for k, v := range clientTags {
			if k == "draft/oper" && !recipient.hasCap("draft/oper-tag") {
				continue
			}
			tags[k] = v
		}
	}
	if recipient.hasCap("message-ids") {
		tags["msgid"] = msgID
	}
	if recipient.hasCap("server-time") {
		tags["time"] = serverTime
	}
	if recipient.hasCap("account-tag") && account != "" {
		tags["account"] = account
	}
	if recipient.hasCap("identity") && did != "" {
		tags["did"] = did
	}
	return tags
}

func (s *Server) handleMODE(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "MODE :Not enough parameters")
		return
	}

	target := msg.Params[0]
	if isValidChannel(target) {
		s.handleChannelMode(c, msg)
	} else {
		s.handleUserMode(c, msg)
	}
}


func (s *Server) handleChannelMode(c *Client, msg *Message) {
	name := msg.Params[0]
	ch := s.getChannel(name)
	if ch == nil {
		c.SendNumeric(ERR_NOSUCHCHANNEL, fmt.Sprintf("%s :No such channel", name))
		return
	}

	var modeStr string
	var params []string
	if len(msg.Params) > 1 {
		modeStr = msg.Params[1]
		params = msg.Params[2:]
	}

	ch.trySendChanEvent(evMode{client: c, modeStr: modeStr, params: params})
}

func (s *Server) handleTOPIC(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "TOPIC :Not enough parameters")
		return
	}

	ch := s.getChannel(msg.Params[0])
	if ch == nil {
		c.SendNumeric(ERR_NOSUCHCHANNEL, fmt.Sprintf("%s :No such channel", msg.Params[0]))
		return
	}

	var newTopic *string
	if len(msg.Params) > 1 {
		t := msg.Trailing()
		newTopic = &t
	}

	ch.trySendChanEvent(evTopic{client: c, newTopic: newTopic})
}



func (s *Server) handleKICK(c *Client, msg *Message) {
	if len(msg.Params) < 2 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "KICK :Not enough parameters")
		return
	}

	ch := s.getChannel(msg.Params[0])
	if ch == nil {
		c.SendNumeric(ERR_NOSUCHCHANNEL, fmt.Sprintf("%s :No such channel", msg.Params[0]))
		return
	}

	target := s.getClient(msg.Params[1])
	if target == nil {
		c.SendNumeric(ERR_NOSUCHNICK, fmt.Sprintf("%s :No such nick/channel", msg.Params[1]))
		return
	}

	reason := target.Nick()
	if len(msg.Params) > 2 {
		reason = msg.Trailing()
	}

	ch.trySendChanEvent(evKick{client: c, target: target, reason: reason})
}

// evInvitedQuery asks whether nick holds an invite to the channel.
type evInvitedQuery struct {
	nick  string
	reply chan bool
}

func (ev evInvitedQuery) handle(ch *Channel) {
	ev.reply <- ch.invites[strings.ToLower(ev.nick)]
}

func (s *Server) handleINVITE(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		// Modern: INVITE alone lists the channels the user is invited to.
		s.mu.RLock()
		chans := make([]*Channel, 0, len(s.channels))
		for _, ch := range s.channels {
			chans = append(chans, ch)
		}
		s.mu.RUnlock()
		for _, ch := range chans {
			reply := make(chan bool, 1)
			if !ch.sendChanEventWithTimeout(evInvitedQuery{nick: c.Nick(), reply: reply}, 2*time.Second) {
				continue
			}
			select {
			case ok := <-reply:
				if ok {
					c.SendNumeric(RPL_INVITELIST, ch.Name())
				}
			case <-time.After(2 * time.Second):
			}
		}
		c.SendNumeric(RPL_ENDOFINVITELIST, ":End of /INVITE list")
		return
	}
	if len(msg.Params) < 2 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "INVITE :Not enough parameters")
		return
	}

	target := s.getClient(msg.Params[0])
	if target == nil {
		c.SendNumeric(ERR_NOSUCHNICK, fmt.Sprintf("%s :No such nick/channel", msg.Params[0]))
		return
	}

	ch := s.getChannel(msg.Params[1])
	if ch == nil {
		c.SendNumeric(ERR_NOSUCHCHANNEL, fmt.Sprintf("%s :No such channel", msg.Params[1]))
		return
	}

	ch.trySendChanEvent(evInvite{client: c, target: target})
}


func (s *Server) handleWHOIS(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NONICKNAMEGIVEN, ":No nickname given")
		return
	}

	nick := msg.Params[0]
	if len(msg.Params) > 1 {
		nick = msg.Params[1]
	}

	target := s.getClient(nick)
	if target == nil {
		// Check for remote user via federation
		if s.federation != nil {
			ru := s.federation.GetRemoteUser(nick)
			if ru != nil {
				s.sendRemoteWhois(c, ru)
				return
			}
		}
		c.SendNumeric(ERR_NOSUCHNICK, fmt.Sprintf("%s :No such nick/channel", nick))
		c.SendNumeric(RPL_ENDOFWHOIS, fmt.Sprintf("%s :End of WHOIS list", nick))
		return
	}

	c.SendNumeric(RPL_WHOISUSER, fmt.Sprintf("%s %s %s * :%s",
		target.Nick(), target.user, target.Host(), target.Realname()))
	c.SendNumeric(RPL_WHOISSERVER, fmt.Sprintf("%s %s :%s", target.Nick(), s.name, s.network))

	// Show account info if logged in
	target.mu.RLock()
	account := target.account
	did := target.did
	identityJSON := target.identity
	identityVerified := target.identityVerified
	target.mu.RUnlock()
	if account != "" {
		c.SendNumeric(RPL_WHOISACCOUNT, fmt.Sprintf("%s %s :is logged in as", target.Nick(), account))
	}

	// Show identity info in WHOIS (per IDENTITY.md spec)
	if identityJSON != "" {
		// Parse the identity document to extract fields
		var doc IdentityDocument
		// Validate depth before parsing to prevent stack exhaustion
		if err := validateJSONDepth([]byte(identityJSON), maxJSONDepth); err == nil {
			if err := json.Unmarshal([]byte(identityJSON), &doc); err == nil {
				// DID line
				c.SendNumeric(RPL_WHOISIDENTITY, fmt.Sprintf("%s :DID %s", target.Nick(), doc.ID))
				// Verified line (only true if this server verified the proof)
				c.SendNumeric(RPL_WHOISIDENTITY, fmt.Sprintf("%s :Verified %t", target.Nick(), identityVerified))
				// AKA lines for each alsoKnownAs
				for _, aka := range doc.AlsoKnownAs {
					c.SendNumeric(RPL_WHOISIDENTITY, fmt.Sprintf("%s :AKA %s", target.Nick(), aka))
				}
				// Homepage from LinkedDomains service
				for _, svc := range doc.Service {
					if svc.Type == "LinkedDomains" {
						c.SendNumeric(RPL_WHOISIDENTITY, fmt.Sprintf("%s :Homepage %s", target.Nick(), svc.ServiceEndpoint))
					}
				}
			}
		}
	} else if did != "" && c.hasCap("identity") {
		// Fallback: show basic DID from SASL if no full identity
		c.SendNumeric(RPL_WHOISIDENTITY, fmt.Sprintf("%s :DID %s", target.Nick(), did))
	}

	// channels - snapshot channel list, then query each channel's goroutine for modes
	target.mu.RLock()
	channelList := make([]*Channel, 0, len(target.channels))
	for _, ch := range target.channels {
		channelList = append(channelList, ch)
	}
	target.mu.RUnlock()

	var chans []string
	for _, ch := range channelList {
		prefix := ""
		reply := make(chan string, 1)
		if !ch.sendChanEventWithTimeout(evMemberModes{target: target, asker: c, reply: reply}, 5*time.Second) {
			continue // skip this channel if event send timed out
		}
		// Use select with timeout to prevent blocking forever if channel crashes
		var modes string
		select {
		case modes = <-reply:
		case <-time.After(5 * time.Second):
			log.Printf("warning: WHOIS member modes reply timeout for channel %s", ch.Name())
			continue
		}
		if modes == "" {
			continue // not shown to this asker
		}
		if strings.Contains(modes, "o") {
			prefix = "@"
		} else if strings.Contains(modes, "v") {
			prefix = "+"
		}
		chans = append(chans, prefix+ch.Name())
	}

	if len(chans) > 0 {
		c.SendNumeric(RPL_WHOISCHANNELS, fmt.Sprintf("%s :%s", target.Nick(), strings.Join(chans, " ")))
	}

	target.mu.RLock()
	isOper := target.modes['o']
	away := target.away
	lastActive := target.lastActive
	target.mu.RUnlock()

	if target.hasMode('Z') {
		c.SendNumeric(RPL_WHOISSECURE, fmt.Sprintf("%s :is using a secure connection", target.Nick()))
	}

	if target.isBot() {
		c.SendNumeric(RPL_WHOISBOT, fmt.Sprintf("%s :is a bot on %s", target.Nick(), s.network))
	}

	if isOper {
		c.SendNumeric(RPL_WHOISOPERATOR, fmt.Sprintf("%s :is an IRC operator", target.Nick()))
	}

	if away != "" {
		c.SendNumeric(RPL_AWAY, fmt.Sprintf("%s :%s", target.Nick(), away))
	}

	s.whoisMetadata(c, target)

	idle := int(time.Since(lastActive).Seconds())
	c.SendNumeric(RPL_WHOISIDLE, fmt.Sprintf("%s %d %d :seconds idle, signon time",
		target.Nick(), idle, target.signon.Unix()))
	c.SendNumeric(RPL_ENDOFWHOIS, fmt.Sprintf("%s :End of WHOIS list", target.Nick()))
}

// sendRemoteWhois sends WHOIS response for a remote user (via federation)
func (s *Server) sendRemoteWhois(c *Client, ru *RemoteUser) {
	c.SendNumeric(RPL_WHOISUSER, fmt.Sprintf("%s %s %s * :%s",
		ru.Nick, ru.Ident, ru.Host, ru.Realname))
	c.SendNumeric(RPL_WHOISSERVER, fmt.Sprintf("%s %s :federated user", ru.Nick, ru.Server))

	// Show identity info if present
	// Remote identities are NOT verified by this server - the origin server verified them
	if ru.Identity != "" {
		var doc IdentityDocument
		// Validate depth before parsing to prevent stack exhaustion
		if err := validateJSONDepth([]byte(ru.Identity), maxJSONDepth); err == nil {
			if err := json.Unmarshal([]byte(ru.Identity), &doc); err == nil {
				// DID line
				c.SendNumeric(RPL_WHOISIDENTITY, fmt.Sprintf("%s :DID %s", ru.Nick, doc.ID))
				// Verified false - this server did not verify the proof; origin server did
				c.SendNumeric(RPL_WHOISIDENTITY, fmt.Sprintf("%s :Verified false", ru.Nick))
				// AKA lines
				for _, aka := range doc.AlsoKnownAs {
					c.SendNumeric(RPL_WHOISIDENTITY, fmt.Sprintf("%s :AKA %s", ru.Nick, aka))
				}
				// Homepage from LinkedDomains service
				for _, svc := range doc.Service {
					if svc.Type == "LinkedDomains" {
						c.SendNumeric(RPL_WHOISIDENTITY, fmt.Sprintf("%s :Homepage %s", ru.Nick, svc.ServiceEndpoint))
					}
				}
			}
		}
	} else if ru.DID != "" && c.hasCap("identity") {
		// Fallback: show basic DID
		c.SendNumeric(RPL_WHOISIDENTITY, fmt.Sprintf("%s :DID %s", ru.Nick, ru.DID))
	}

	c.SendNumeric(RPL_ENDOFWHOIS, fmt.Sprintf("%s :End of WHOIS list", ru.Nick))
}

func (s *Server) handleAWAY(c *Client, msg *Message) {
	awayMsg := ""
	if len(msg.Params) > 0 {
		awayMsg = msg.Trailing()
	}
	c.mu.Lock()
	c.away = awayMsg
	c.mu.Unlock()

	if !c.registered {
		return // draft/pre-away: kept silently until the client is in
	}

	// away-notify: AWAY with no parameter means back (ircv3-away-notify).
	// "AWAY *" (draft/pre-away) is an away message of "*": not present.
	if awayMsg == "" {
		c.SendNumeric(RPL_UNAWAY, ":You are no longer marked as being away")
		s.notifyCommon(c, "away-notify", fmt.Sprintf(":%s AWAY", c.Prefix()), false)
	} else {
		c.SendNumeric(RPL_NOWAWAY, ":You have been marked as being away")
		s.notifyCommon(c, "away-notify", fmt.Sprintf(":%s AWAY :%s", c.Prefix(), awayMsg), false)
	}
}

// redactLine is the REDACT a client with draft/message-redaction is sent.
func redactLine(prefix, target, msgid, reason string) string {
	if reason == "" {
		return fmt.Sprintf(":%s REDACT %s %s", prefix, target, msgid)
	}
	return fmt.Sprintf(":%s REDACT %s %s :%s", prefix, target, msgid, reason)
}

// evRedact redacts a channel message on the channel's goroutine, where
// membership and op status can be read.
type evRedact struct {
	client *Client
	msgid  string
	reason string
}

func (ev evRedact) handle(ch *Channel) {
	c := ev.client
	if !ch.isMember(c) {
		c.sendFail("REDACT", "INVALID_TARGET", "You're not on that channel", ch.Name())
		return
	}
	op := ch.isOp(c)
	found, allowed := ch.server.history.RedactChannelMessage(ch.Name(), ev.msgid, func(m StoredMessage) bool {
		return op || m.sentBy(c)
	})
	switch {
	case !found:
		c.sendFail("REDACT", "UNKNOWN_MSGID", "This message does not exist or is too old", ch.Name(), ev.msgid)
		return
	case !allowed:
		c.sendFail("REDACT", "REDACT_FORBIDDEN", "You are not allowed to redact this message", ch.Name(), ev.msgid)
		return
	}
	line := redactLine(c.Prefix(), ch.Name(), ev.msgid, ev.reason)
	for m := range ch.members {
		if m.hasCap("draft/message-redaction") {
			m.Send(line)
		}
	}
}

// handleREDACT implements draft/message-redaction: the sender may redact
// their own message, and a channel operator any message in the channel.
func (s *Server) handleREDACT(c *Client, msg *Message) {
	if !c.hasCap("draft/message-redaction") {
		c.SendNumeric(ERR_UNKNOWNCOMMAND, "REDACT :Unknown command")
		return
	}
	if len(msg.Params) < 2 {
		c.sendFail("REDACT", "NEED_MORE_PARAMS", "Not enough parameters")
		return
	}
	target, msgid := msg.Params[0], msg.Params[1]
	reason := ""
	if len(msg.Params) > 2 {
		reason = msg.Params[len(msg.Params)-1]
	}

	if isValidChannel(target) {
		ch := s.getChannel(target)
		if ch == nil {
			c.sendFail("REDACT", "INVALID_TARGET", "No such channel", target)
			return
		}
		ch.trySendChanEvent(evRedact{client: c, msgid: msgid, reason: reason})
		return
	}

	peer := s.getClient(target)
	if peer == nil {
		c.sendFail("REDACT", "INVALID_TARGET", "No such nick", target)
		return
	}
	found, allowed := s.history.RedactDMMessage(historyID(c), historyID(peer), msgid, func(m StoredMessage) bool {
		return m.sentBy(c)
	})
	switch {
	case !found:
		c.sendFail("REDACT", "UNKNOWN_MSGID", "This message does not exist or is too old", target, msgid)
		return
	case !allowed:
		c.sendFail("REDACT", "REDACT_FORBIDDEN", "You are not allowed to redact this message", target, msgid)
		return
	}
	if peer.hasCap("draft/message-redaction") {
		peer.Send(redactLine(c.Prefix(), peer.Nick(), msgid, reason))
	}
	c.Send(redactLine(c.Prefix(), target, msgid, reason))
}

// botMode is the user mode marking a bot (ircv3-bot-mode), advertised as BOT.
const botMode = 'B'

func (c *Client) isBot() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.modes[botMode]
}

// maxRealnameLen bounds SETNAME, and is advertised as NAMELEN.
const maxRealnameLen = 200

func (s *Server) handleSETNAME(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.sendFail("SETNAME", "INVALID_REALNAME", "Realname is not valid")
		return
	}
	name := msg.Trailing()
	if name == "" || len(name) > maxRealnameLen {
		c.sendFail("SETNAME", "INVALID_REALNAME", "Realname is not valid")
		return
	}
	c.mu.Lock()
	c.realname = name
	c.mu.Unlock()
	line := fmt.Sprintf(":%s SETNAME :%s", c.Prefix(), name)
	s.notifyCommon(c, "setname", line, true)
}

func (s *Server) handleISON(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "ISON :Not enough parameters")
		return
	}

	var online []string
	for _, nick := range msg.Params {
		if s.getClient(nick) != nil {
			online = append(online, nick)
		}
	}
	c.SendNumeric(RPL_ISON, ":"+strings.Join(online, " "))
}

func (s *Server) handleUSERHOST(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "USERHOST :Not enough parameters")
		return
	}

	var results []string
	for i, nick := range msg.Params {
		if i >= 5 {
			break
		}
		target := s.getClient(nick)
		if target != nil {
			target.mu.RLock()
			oper := ""
			if target.modes['o'] {
				oper = "*"
			}
			away := "+"
			if target.away != "" {
				away = "-"
			}
			target.mu.RUnlock()
			results = append(results, fmt.Sprintf("%s%s=%s%s@%s",
				target.Nick(), oper, away, target.user, target.Host()))
		}
	}
	c.SendNumeric(RPL_USERHOST, ":"+strings.Join(results, " "))
}

const monitorLimit = 100 // max nicks per client

func (s *Server) handleMONITOR(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "MONITOR :Not enough parameters")
		return
	}

	cmd := strings.ToUpper(msg.Params[0])
	switch cmd {
	case "+":
		// Add nicks to monitor list
		if len(msg.Params) < 2 {
			return
		}
		nicks := strings.Split(msg.Params[1], ",")
		// First pass: add to monitor list (holding c.mu)
		var addedNicks []string
		c.mu.Lock()
		for _, nick := range nicks {
			nick = strings.TrimSpace(nick)
			if nick == "" {
				continue
			}
			if len(c.monitor) >= monitorLimit {
				c.mu.Unlock()
				c.SendNumeric(ERR_MONLISTFULL, fmt.Sprintf("%d %s :Monitor list is full", monitorLimit, nick))
				return
			}
			c.monitor[strings.ToLower(nick)] = true
			addedNicks = append(addedNicks, nick)
		}
		c.mu.Unlock()
		// Second pass: check online status (without holding c.mu to avoid lock ordering issues)
		var online, offline []string
		for _, nick := range addedNicks {
			if target := s.getClient(nick); target != nil {
				online = append(online, target.Nick())
			} else {
				offline = append(offline, nick)
			}
		}
		if len(online) > 0 {
			c.SendNumeric(RPL_MONONLINE, ":"+strings.Join(online, ","))
		}
		if len(offline) > 0 {
			c.SendNumeric(RPL_MONOFFLINE, ":"+strings.Join(offline, ","))
		}

	case "-":
		// Remove nicks from monitor list
		if len(msg.Params) < 2 {
			return
		}
		nicks := strings.Split(msg.Params[1], ",")
		c.mu.Lock()
		for _, nick := range nicks {
			delete(c.monitor, strings.ToLower(strings.TrimSpace(nick)))
		}
		c.mu.Unlock()

	case "C":
		// Clear monitor list
		c.mu.Lock()
		c.monitor = make(map[string]bool)
		c.mu.Unlock()

	case "L":
		// List monitored nicks
		c.mu.RLock()
		nicks := make([]string, 0, len(c.monitor))
		for nick := range c.monitor {
			nicks = append(nicks, nick)
		}
		c.mu.RUnlock()
		if len(nicks) > 0 {
			c.SendNumeric(RPL_MONLIST, ":"+strings.Join(nicks, ","))
		}
		c.SendNumeric(RPL_ENDOFMONLIST, ":End of MONITOR list")

	case "S":
		// Status - report online/offline for all monitored
		// Copy monitor list first to avoid holding lock while calling getClient
		c.mu.RLock()
		monitoredNicks := make([]string, 0, len(c.monitor))
		for nick := range c.monitor {
			monitoredNicks = append(monitoredNicks, nick)
		}
		c.mu.RUnlock()
		var online, offline []string
		for _, nick := range monitoredNicks {
			if target := s.getClient(nick); target != nil {
				online = append(online, target.Nick())
			} else {
				offline = append(offline, nick)
			}
		}
		if len(online) > 0 {
			c.SendNumeric(RPL_MONONLINE, ":"+strings.Join(online, ","))
		}
		if len(offline) > 0 {
			c.SendNumeric(RPL_MONOFFLINE, ":"+strings.Join(offline, ","))
		}
	}
}

func (s *Server) handleWATCH(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "WATCH :Not enough parameters")
		return
	}

	// WATCH uses +nick/-nick format or single letter commands
	arg := msg.Params[0]

	switch strings.ToUpper(arg) {
	case "L", "l":
		// List watched nicks with status
		// Copy watch list first to avoid holding lock while calling getClient
		c.mu.RLock()
		watchedNicks := make([]string, 0, len(c.watch))
		for nick := range c.watch {
			watchedNicks = append(watchedNicks, nick)
		}
		c.mu.RUnlock()
		for _, nick := range watchedNicks {
			if target := s.getClient(nick); target != nil {
				target.mu.RLock()
				c.SendNumeric(RPL_NOWON, fmt.Sprintf("%s %s %s %d :is online", target.Nick(), target.user, target.Host(), target.signon.Unix()))
				target.mu.RUnlock()
			} else {
				c.SendNumeric(RPL_NOWOFF, fmt.Sprintf("%s * * 0 :is offline", nick))
			}
		}
		c.SendNumeric(RPL_ENDOFWATCHLIST, ":End of WATCH l")

	case "C", "c":
		// Clear watch list
		c.mu.Lock()
		c.watch = make(map[string]bool)
		c.mu.Unlock()

	case "S", "s":
		// Stats
		c.mu.RLock()
		count := len(c.watch)
		c.mu.RUnlock()
		c.SendNumeric(RPL_WATCHSTAT, fmt.Sprintf(":You have %d entries in your watch list", count))

	default:
		// +nick or -nick format
		for _, param := range msg.Params {
			if len(param) < 2 {
				continue
			}
			op := param[0]
			nick := param[1:]
			nickLower := strings.ToLower(nick)

			switch op {
			case '+':
				c.mu.Lock()
				c.watch[nickLower] = true
				c.mu.Unlock()
				// Check online status after releasing lock to avoid lock ordering issues
				if target := s.getClient(nick); target != nil {
					target.mu.RLock()
					c.SendNumeric(RPL_NOWON, fmt.Sprintf("%s %s %s %d :is online", target.Nick(), target.user, target.Host(), target.signon.Unix()))
					target.mu.RUnlock()
				} else {
					c.SendNumeric(RPL_NOWOFF, fmt.Sprintf("%s * * 0 :is offline", nick))
				}
			case '-':
				c.mu.Lock()
				delete(c.watch, nickLower)
				c.mu.Unlock()
				c.SendNumeric(RPL_WATCHOFF, fmt.Sprintf("%s * * 0 :stopped watching", nick))
			}
		}
	}
}

func (s *Server) handleOPER(c *Client, msg *Message) {
	if len(msg.Params) < 2 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "OPER :Not enough parameters")
		return
	}

	if s.operPass == "" || subtle.ConstantTimeCompare([]byte(msg.Params[1]), []byte(s.operPass)) != 1 {
		c.SendNumeric(ERR_PASSWDMISMATCH, ":Password incorrect")
		return
	}

	c.mu.Lock()
	c.modes['o'] = true
	c.mu.Unlock()

	c.SendNumeric(RPL_YOUREOPER, ":You are now an IRC operator")
	c.SendFrom(c.Prefix(), "MODE", c.Nick(), "+o")
}

func (s *Server) handleKILL(c *Client, msg *Message) {
	c.mu.RLock()
	isOper := c.modes['o']
	c.mu.RUnlock()

	if !isOper {
		c.SendNumeric(ERR_NOPRIVILEGES, ":Permission Denied- You're not an IRC operator")
		return
	}

	if len(msg.Params) < 2 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "KILL :Not enough parameters")
		return
	}

	target := s.getClient(msg.Params[0])
	if target == nil {
		c.SendNumeric(ERR_NOSUCHNICK, fmt.Sprintf("%s :No such nick/channel", msg.Params[0]))
		return
	}

	reason := msg.Trailing()
	target.Send(fmt.Sprintf(":%s KILL %s :%s", c.Prefix(), target.Nick(), reason))
	quit := fmt.Sprintf("Killed (%s (%s))", c.Nick(), reason)
	target.mu.RLock()
	for _, ch := range target.channels {
		ch.trySendChanEvent(evQuit{client: target, reason: quit})
	}
	target.mu.RUnlock()
	s.snotice(fmt.Sprintf("%s killed %s (%s)", c.Nick(), target.Nick(), reason))
	s.removeClient(target)
}

func (s *Server) handleCHATHISTORY(c *Client, msg *Message) {
	if !c.hasCap("draft/chathistory") {
		c.SendNumeric(ERR_UNKNOWNCOMMAND, "CHATHISTORY :Unknown command")
		return
	}
	// ponytail: no label tracking for chathistory for now
	s.chathistory.Handle(c, msg, "")
}

// RPL_IDENTITYCHALLENGE numeric for identity challenges
// Using 761 (vendor-specific range) to avoid conflict with 903 (RPL_SASLSUCCESS)

func (s *Server) handleIDENTITY(c *Client, msg *Message) {
	if len(msg.Params) == 0 {
		c.SendNumeric(ERR_NEEDMOREPARAMS, "IDENTITY :Not enough parameters")
		return
	}

	subcmd := strings.ToUpper(msg.Params[0])
	switch subcmd {
	case "CHALLENGE":
		// Rate limit: max 1 challenge per 10 seconds per client
		const challengeRateLimit = 10 * time.Second
		c.mu.Lock()
		if time.Since(c.lastChallengeTime) < challengeRateLimit {
			c.mu.Unlock()
			c.sendFail("IDENTITY", "RATE_LIMITED", "Too many challenge requests; try again later")
			return
		}
		c.lastChallengeTime = time.Now()
		c.mu.Unlock()

		// Generate challenge: irc:<nick>@<server>:<unix-timestamp>
		challenge := GenerateChallenge(c.Nick(), s.name)
		s.challenges.Set(c, challenge.Raw)
		// A server IDENTITY message, not a numeric: 761 is metadata-2's
		// RPL_KEYVALUE and 903 is RPL_SASLSUCCESS.
		c.Send(fmt.Sprintf(":%s IDENTITY CHALLENGE :%s", s.name, challenge.Raw))
	default:
		c.SendNumeric(ERR_UNKNOWNCOMMAND, fmt.Sprintf("IDENTITY %s :Unknown subcommand", subcmd))
	}
}

// Validation helpers
func isValidNick(nick string) bool {
	if nick == "" || len(nick) > maxNickLen {
		return false
	}
	first := nick[0]
	if !((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') ||
		first == '_' || first == '[' || first == ']' || first == '\\' ||
		first == '^' || first == '{' || first == '}' || first == '|' || first == '`') {
		return false
	}
	for _, r := range nick[1:] {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '-' ||
			r == '[' || r == ']' || r == '\\' || r == '^' ||
			r == '{' || r == '}' || r == '|' || r == '`') {
			return false
		}
	}
	return true
}

func isValidChannel(name string) bool {
	if len(name) < 2 || len(name) > maxChannelLen {
		return false
	}
	if name[0] != '#' {
		return false
	}
	for _, r := range name {
		if r == ' ' || r == ',' || r == 7 {
			return false
		}
	}
	return true
}

func matchMask(s, mask string) bool {
	// ponytail: simple glob match, upgrade to regex if IRC wildcards need more
	s = strings.ToLower(s)
	mask = strings.ToLower(mask)

	mi, si := 0, 0
	starIdx, matchIdx := -1, -1

	for si < len(s) {
		if mi < len(mask) && (mask[mi] == '?' || mask[mi] == s[si]) {
			mi++
			si++
		} else if mi < len(mask) && mask[mi] == '*' {
			starIdx = mi
			matchIdx = si
			mi++
		} else if starIdx != -1 {
			mi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}

	for mi < len(mask) && mask[mi] == '*' {
		mi++
	}
	return mi == len(mask)
}

// runInit handles the --init mode: generates ECDSA for TLS + Ed25519 for federation
func runInit(hostname, admin, addr, dataPath string) error {
	keyFile := filepath.Join(dataPath, "server.key")
	certFile := filepath.Join(dataPath, "server.crt")
	fedKeyFile := filepath.Join(dataPath, "fed.key")

	// Ensure data directory exists
	if err := os.MkdirAll(dataPath, 0755); err != nil {
		return fmt.Errorf("failed to create data directory: %w", err)
	}

	// Check if key already exists
	if _, err := os.Stat(keyFile); err == nil {
		return fmt.Errorf("%s already exists; remove it first to regenerate", keyFile)
	}

	// Generate ECDSA keypair for TLS (P-256 for macOS compatibility)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("failed to generate ECDSA keypair: %w", err)
	}

	// Save ECDSA private key
	ecdsaKeyBytes, err := x509.MarshalPKCS8PrivateKey(ecdsaKey)
	if err != nil {
		return fmt.Errorf("failed to marshal ECDSA key: %w", err)
	}
	ecdsaKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: ecdsaKeyBytes,
	})
	if err := os.WriteFile(keyFile, ecdsaKeyPEM, 0600); err != nil {
		return fmt.Errorf("failed to write server.key: %w", err)
	}

	// Generate Ed25519 keypair for federation signing
	edPubKey, edPrivKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("failed to generate Ed25519 keypair: %w", err)
	}

	// Save Ed25519 private key
	edKeyBytes, err := x509.MarshalPKCS8PrivateKey(edPrivKey)
	if err != nil {
		return fmt.Errorf("failed to marshal Ed25519 key: %w", err)
	}
	edKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: edKeyBytes,
	})
	if err := os.WriteFile(fedKeyFile, edKeyPEM, 0600); err != nil {
		return fmt.Errorf("failed to write fed.key: %w", err)
	}

	// Generate self-signed TLS certificate with ECDSA key
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("failed to generate serial number: %w", err)
	}

	certHostname := hostname
	if certHostname == "" {
		certHostname = "localhost"
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"IRC Server"},
			CommonName:   certHostname,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour), // 1 year
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{certHostname},
	}

	// Add IP address if hostname looks like one
	if ip := net.ParseIP(certHostname); ip != nil {
		template.IPAddresses = []net.IP{ip}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &ecdsaKey.PublicKey, ecdsaKey)
	if err != nil {
		return fmt.Errorf("failed to create certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})
	if err := os.WriteFile(certFile, certPEM, 0644); err != nil {
		return fmt.Errorf("failed to write server.crt: %w", err)
	}

	// Extract port from addr
	port := 6697
	if _, portStr, err := net.SplitHostPort(addr); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil {
			port = p
		}
	}

	// Output JSON block for servers.json
	displayHostname := hostname
	if displayHostname == "" {
		displayHostname = "localhost"
	}

	pubKeyBase64 := base64.StdEncoding.EncodeToString(edPubKey)

	serverEntry := map[string]interface{}{
		displayHostname: map[string]interface{}{
			"port":   port,
			"pubkey": "ed25519:" + pubKeyBase64,
			"admin":  admin,
		},
	}

	jsonOut, err := json.MarshalIndent(serverEntry, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}

	log.Printf("Generated server.key (ECDSA/TLS), server.crt, and fed.key (Ed25519/federation)")
	log.Printf("Add to servers.json:")
	fmt.Println(string(jsonOut))

	return nil
}

// envOrFlag returns the environment variable value if set, otherwise the flag default.
func envOrFlag(envName, flagVal string) string {
	if v := os.Getenv(envName); v != "" {
		return v
	}
	return flagVal
}

func main() {
	addr := flag.String("addr", ":6697", "Listen address")
	certFile := flag.String("cert", "", "TLS certificate file")
	keyFile := flag.String("key", "", "TLS key file")
	dataDir := flag.String("data", "", "Data directory for keys and cache")
	name := flag.String("name", "", "Server name")
	network := flag.String("network", "", "Network name")
	password := flag.String("password", "", "Server password (optional)")
	operPass := flag.String("operpass", "", "Operator password (optional)")
	motdFile := flag.String("motd", "", "MOTD file (optional)")

	// Federation flags
	discoveryURL := flag.String("discovery-url", "", "URL of servers.json for federation (optional)")
	discoveryCache := flag.String("discovery-cache", "", "Local cache path for servers.json")
	discoveryToken := flag.String("discovery-token", "", "GitHub API token for private repos (optional)")
	fedKeyFile := flag.String("fed-key", "", "Ed25519 private key for federation signing")

	// Tor flags
	torSocks := flag.String("tor-socks", "", "Tor SOCKS5 proxy address for .onion peers (e.g., 127.0.0.1:9050)")
	torControl := flag.String("tor-control", "", "Tor control port for hidden service (e.g., 127.0.0.1:9051)")
	torPassword := flag.String("tor-password", "", "Tor control port password")
	torCookie := flag.String("tor-cookie", "", "Path to Tor control_auth_cookie file")
	onionMode := flag.Bool("onion", false, "Enable hidden service listener")
	torClientAddr := flag.String("tor-client-addr", "", "Separate listener for Tor clients with _tor_ nicks (e.g., 127.0.0.1:6698)")

	// SSH flags
	sshAddr := flag.String("ssh-addr", "", "SSH listener address (e.g., :2222)")
	sshHostKey := flag.String("ssh-host-key", "", "SSH host key file (default: <data>/ssh_host_key)")

	// OIDC flags
	oidcIssuer := flag.String("oidc-issuer", "", "OIDC issuer URL (e.g., https://login.microsoftonline.com/tenant/v2.0)")
	oidcClientID := flag.String("oidc-client-id", "", "OIDC client ID")
	oidcClientSecret := flag.String("oidc-client-secret", "", "OIDC client secret (optional for public clients)")

	// Init mode flags
	dccMode := flag.String("dcc", dccModeRelay, "DCC policy: relay (through the server, keeping hosts cloaked), passthrough, or refuse")
	dccHost := flag.String("dcc-host", "", "Address DCC receivers are told to connect to (default: the address they reached the server on)")
	dccPorts := flag.String("dcc-ports", "", "Port or range for DCC relay listeners, e.g. 50000-50100 (default: any free port)")
	registration := flag.String("registration", "open", "Account registration with REGISTER: open or closed")
	requireAccount := flag.Bool("require-account", false, "Clients must log in (SASL or REGISTER) before connecting")
	accountCloak := flag.Bool("account-cloak", true, "Show logged-in users with the host <account>.users.<server>")
	filehostOn := flag.Bool("filehost", true, "Offer file uploads (soju.im/FILEHOST) on the --ws-addr listener")
	filehostURL := flag.String("filehost-url", "", "Public URL of the upload endpoint (default: https://<server name><ws port>/upload)")
	filehostMax := flag.Int("filehost-max-mb", 25, "Largest upload, in MB; an account may keep ten times this")
	filehostDays := flag.Int("filehost-days", 30, "Days an upload is kept")
	webpushOn := flag.Bool("webpush", true, "Offer soju.im/webpush push notifications to logged-in clients")
	stsDuration := flag.Int("sts-duration", 2592000, "Seconds clients must keep to TLS for this host (IRCv3 sts); 0 clears a policy, -1 offers none")
	webircPass := flag.String("webirc-password", "", "Password a WebIRC gateway presents with WEBIRC (default: WEBIRC refused)")
	wsAddr := flag.String("ws-addr", "", "Listen address for IRC over WebSocket (TLS), e.g. :8097")
	wsOrigins := flag.String("ws-origins", "", "Comma-separated Origin values allowed to open a WebSocket (default: any)")
	icon := flag.String("icon", "", "URL of the network's icon, advertised as draft/ICON (may contain {size})")
	initMode := flag.Bool("init", false, "Initialize server keys and certificate")
	initHostname := flag.String("hostname", "", "Server hostname for init mode")
	initAdmin := flag.String("admin", "", "Admin email for init mode")

	flag.Parse()

	// Apply env var fallbacks
	dataPath := envOrFlag("MESHIRCD_DATA", *dataDir)
	if dataPath == "" {
		if _, err := os.Stat("/data"); err == nil {
			dataPath = "/data" // container default
		} else {
			dataPath = "." // local default
		}
	}
	serverName := envOrFlag("MESHIRCD_HOSTNAME", *name)
	if serverName == "" {
		serverName = "irc.local"
	}
	networkName := envOrFlag("MESHIRCD_NETWORK", *network)
	if networkName == "" {
		networkName = "MeshIRCd"
	}
	discURL := envOrFlag("MESHIRCD_DISCOVERY_URL", *discoveryURL)
	discToken := envOrFlag("MESHIRCD_DISCOVERY_TOKEN", *discoveryToken)

	certPath := *certFile
	if certPath == "" {
		certPath = filepath.Join(dataPath, "server.crt")
	}
	keyPath := *keyFile
	if keyPath == "" {
		keyPath = filepath.Join(dataPath, "server.key")
	}

	// Handle init mode
	if *initMode {
		initHost := envOrFlag("MESHIRCD_HOSTNAME", *initHostname)
		initAdm := envOrFlag("MESHIRCD_ADMIN", *initAdmin)
		if err := runInit(initHost, initAdm, *addr, dataPath); err != nil {
			log.Fatalf("Init failed: %v", err)
		}
		return
	}

	server := newServer(serverName, networkName, *password, *operPass)
	dccRelay, err := newDCCRelay(envOrFlag("MESHIRCD_DCC", *dccMode), envOrFlag("MESHIRCD_DCC_HOST", *dccHost), envOrFlag("MESHIRCD_DCC_PORTS", *dccPorts))
	if err != nil {
		log.Fatalf("%v", err)
	}
	server.dcc = dccRelay
	server.admin = envOrFlag("MESHIRCD_ADMIN", *initAdmin)
	switch reg := envOrFlag("MESHIRCD_REGISTRATION", *registration); reg {
	case "open":
		server.registrationOpen = true
	case "closed":
		server.registrationOpen = false
	default:
		log.Fatalf("--registration %q: want open or closed", reg)
	}
	server.requireAccount = *requireAccount || os.Getenv("MESHIRCD_REQUIRE_ACCOUNT") == "true"
	server.accountCloaks = *accountCloak && os.Getenv("MESHIRCD_ACCOUNT_CLOAK") != "false"
	server.icon = envOrFlag("MESHIRCD_ICON", *icon)
	server.webircPassword = envOrFlag("MESHIRCD_WEBIRC_PASSWORD", *webircPass)
	server.stsDuration = *stsDuration
	if *webpushOn && os.Getenv("MESHIRCD_WEBPUSH") != "false" {
		wp, err := newWebPush(server, dataPath)
		if err != nil {
			log.Fatalf("webpush: %v", err)
		}
		server.webpush = wp
	}
	if err := server.ircv3.accounts.load(filepath.Join(dataPath, "accounts.json")); err != nil {
		log.Fatalf("accounts: %v", err)
	}

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		log.Fatalf("Failed to load TLS cert: %v", err)
	}

	server.reload.certPath, server.reload.keyPath = certPath, keyPath
	server.reload.cert.Store(&cert)
	config := &tls.Config{
		GetCertificate: server.getCertificate, // REHASH replaces the certificate
		MinVersion:     tls.VersionTLS12,
		ClientAuth:   tls.RequestClientCert, // Request but don't require for SASL EXTERNAL
	}

	listener, err := tls.Listen("tcp", *addr, config)
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}
	defer listener.Close()

	// IRC over WebSocket, for web clients, and the file host beside it
	if wsListen := envOrFlag("MESHIRCD_WS_ADDR", *wsAddr); wsListen != "" {
		if *filehostOn && os.Getenv("MESHIRCD_FILEHOST") != "false" {
			public := envOrFlag("MESHIRCD_FILEHOST_URL", *filehostURL)
			if public == "" {
				_, port, _ := net.SplitHostPort(wsListen)
				public = "https://" + serverName + ":" + port + "/upload"
			}
			var origins []string
			if o := envOrFlag("MESHIRCD_WS_ORIGINS", *wsOrigins); o != "" {
				origins = strings.Split(o, ",")
			}
			fh, err := newFileHost(server, filepath.Join(dataPath, "uploads"), public, *filehostMax, *filehostDays, origins)
			if err != nil {
				log.Fatalf("filehost: %v", err)
			}
			server.filehost = fh
		}
		wsl, err := tls.Listen("tcp", wsListen, config)
		if err != nil {
			log.Fatalf("WebSocket listen: %v", err)
		}
		var origins []string
		if o := envOrFlag("MESHIRCD_WS_ORIGINS", *wsOrigins); o != "" {
			origins = strings.Split(o, ",")
		}
		go serveWebSocket(wsl, server, origins)
		log.Printf("WebSocket listener on %s", wsListen)
	}


	// Load local MOTD: flag > env var > default path
	motdPath := *motdFile
	if motdPath == "" {
		motdPath = os.Getenv("MESHIRCD_MOTD")
	}
	if motdPath == "" {
		// Try default path
		defaultMOTD := filepath.Join(dataPath, "motd.txt")
		if _, err := os.Stat(defaultMOTD); err == nil {
			motdPath = defaultMOTD
		}
	}
	server.reload.motdPath = motdPath
	server.loadMOTD()

	// Initialize Tor if configured
	torSOCKS := envOrFlag("TOR_SOCKS", *torSocks)
	torCtrl := envOrFlag("TOR_CONTROL", *torControl)
	torPass := envOrFlag("TOR_PASSWORD", *torPassword)
	torCookiePath := envOrFlag("TOR_COOKIE", *torCookie)
	enableOnion := *onionMode || os.Getenv("MESHIRCD_ONION") == "true"

	if torSOCKS != "" {
		SetTorDialer(NewTorDialer(torSOCKS))
		log.Printf("Tor SOCKS5 enabled: %s (can connect to .onion peers)", torSOCKS)
	}

	var hiddenService *HiddenService
	if enableOnion && torCtrl != "" {
		cfg := TorConfig{
			ControlAddr: torCtrl,
			ControlPass: torPass,
			CookiePath:  torCookiePath,
		}
		var err error
		hiddenService, err = NewHiddenService(cfg)
		if err != nil {
			log.Printf("Warning: failed to setup hidden service: %v", err)
		} else {
			// Extract port from addr flag
			_, portStr, _ := net.SplitHostPort(*addr)
			port := 6697
			if portStr != "" {
				fmt.Sscanf(portStr, "%d", &port)
			}
			onionAddr, err := hiddenService.Start(port)
			if err != nil {
				log.Printf("Warning: failed to start hidden service: %v", err)
			} else {
				log.Printf("Hidden service: %s:%d", onionAddr, port)
			}
		}
	}

	// Start Tor client listener if configured
	torClientListenAddr := envOrFlag("MESHIRCD_TOR_CLIENT_ADDR", *torClientAddr)
	if torClientListenAddr != "" {
		torListener, err := NewTorClientListener(torClientListenAddr, config, server)
		if err != nil {
			log.Printf("Warning: Tor client listener failed: %v", err)
		} else {
			torListener.Start()
			log.Printf("Tor client listener on %s (clients get _tor_ nicks)", torClientListenAddr)

			// If hidden service is running, point it to this listener
			if hiddenService != nil && hiddenService.OnionAddress() != "" {
				_, portStr, _ := net.SplitHostPort(torClientListenAddr)
				log.Printf("Hidden service clients: %s:%s → _tor_* nicks", hiddenService.OnionAddress(), portStr)
			}
		}
	}

	// Initialize federation if discovery URL is configured
	if discURL != "" {
		cachePath := *discoveryCache
		if cachePath == "" {
			cachePath = filepath.Join(dataPath, "servers.json")
		}

		discovery := NewDiscovery(discURL, cachePath, discToken)

		// Load Ed25519 federation key (separate from TLS cert)
		fedKeyPath := *fedKeyFile
		if fedKeyPath == "" {
			fedKeyPath = filepath.Join(dataPath, "fed.key")
		}

		var edPrivKey ed25519.PrivateKey
		fedKeyData, err := os.ReadFile(fedKeyPath)
		if err != nil {
			log.Printf("Federation key not found at %s; federation disabled", fedKeyPath)
		} else {
			block, _ := pem.Decode(fedKeyData)
			if block == nil {
				log.Printf("Federation key invalid PEM; federation disabled")
			} else {
				key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
				if err != nil {
					log.Printf("Federation key parse error: %v; federation disabled", err)
				} else if k, ok := key.(ed25519.PrivateKey); !ok {
					log.Printf("Federation key not Ed25519 (got %T); federation disabled", key)
				} else {
					edPrivKey = k
				}
			}
		}

		if edPrivKey != nil {
			fm := NewFederationManager(server, serverName, edPrivKey, cert, discovery)
			server.federation = fm

			if err := fm.Start(); err != nil {
				log.Printf("Federation failed to start: %v (continuing without federation)", err)
			} else {
				log.Printf("Federation enabled, discovery URL: %s", discURL)
				defer fm.Stop()
			}
		}
	}

	// Start SSH server if configured
	sshListenAddr := envOrFlag("MESHIRCD_SSH_ADDR", *sshAddr)
	if sshListenAddr != "" {
		hostKeyPath := *sshHostKey
		if hostKeyPath == "" {
			hostKeyPath = filepath.Join(dataPath, "ssh_host_key")
		}
		sshServer, err := NewSSHServer(hostKeyPath, server)
		if err != nil {
			log.Printf("Warning: SSH server setup failed: %v", err)
		} else {
			if err := sshServer.Listen(sshListenAddr); err != nil {
				log.Printf("Warning: SSH server listen failed: %v", err)
			}
		}
	}

	// Configure OIDC if provided
	oidcIssuerURL := envOrFlag("OIDC_ISSUER", *oidcIssuer)
	oidcClient := envOrFlag("OIDC_CLIENT_ID", *oidcClientID)
	oidcSecret := envOrFlag("OIDC_CLIENT_SECRET", *oidcClientSecret)
	if oidcIssuerURL != "" && oidcClient != "" {
		SetOIDCProvider(OIDCConfig{
			Issuer:       oidcIssuerURL,
			ClientID:     oidcClient,
			ClientSecret: oidcSecret,
		})
	}

	log.Printf("IRC server listening on %s (TLS)", *addr)

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Accept error: %v", err)
			continue
		}

		client := newClient(conn, server)
		go client.writeLoop()
		go client.readLoop()
	}
}
