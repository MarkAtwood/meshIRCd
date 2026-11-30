package main

// Server queries (Modern; RFC 2812 3.4, 4) and operator verbs: ADMIN, INFO,
// LINKS, STATS, HELP, USERS, SUMMON, WALLOPS, REHASH, CONNECT, SQUIT,
// RESTART, DIE, TRACE, SERVLIST, SQUERY.

import (
	"crypto/tls"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	RPL_TRACEOPERATOR   = "204"
	RPL_TRACEUSER       = "205"
	RPL_TRACESERVER     = "206"
	RPL_STATSLINKINFO   = "211"
	RPL_STATSCOMMANDS   = "212"
	RPL_ENDOFSTATS      = "219"
	RPL_SERVLIST        = "234"
	RPL_SERVLISTEND     = "235"
	RPL_STATSUPTIME     = "242"
	RPL_ADMINME         = "256"
	RPL_ADMINLOC1       = "257"
	RPL_ADMINLOC2       = "258"
	RPL_ADMINEMAIL      = "259"
	RPL_TRACEEND        = "262"
	RPL_LINKS           = "364"
	RPL_ENDOFLINKS      = "365"
	RPL_INFO            = "371"
	RPL_ENDOFINFO       = "374"
	RPL_REHASHING       = "382"
	ERR_NOSUCHSERVICE   = "408"
	ERR_SUMMONDISABLED  = "445"
	ERR_USERSDISABLED   = "446"
	ERR_HELPNOTFOUND    = "524"
	RPL_HELPSTART       = "704"
	RPL_HELPTXT         = "705"
	RPL_ENDOFHELP       = "706"
)

// commandStats counts each parsed command and its octets, for STATS m.
type commandStats struct {
	mu     sync.Mutex
	counts map[string][2]int64 // command -> {count, octets}
}

func (cs *commandStats) note(cmd string, octets int) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.counts == nil {
		cs.counts = make(map[string][2]int64)
	}
	v := cs.counts[cmd]
	v[0]++
	v[1] += int64(octets)
	cs.counts[cmd] = v
}

// reloadable is the state REHASH re-reads.
type reloadable struct {
	motdPath, certPath, keyPath string
	cert                        atomic.Pointer[tls.Certificate]
}

// getCertificate serves the current certificate, so REHASH takes effect for
// new connections without a restart.
func (s *Server) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.reload.cert.Load(), nil
}

func (s *Server) loadMOTD() {
	if s.reload.motdPath == "" {
		return
	}
	if data, err := os.ReadFile(s.reload.motdPath); err == nil {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		s.mu.Lock()
		s.motd = lines
		s.mu.Unlock()
	}
}

// helpText is HELP's one line per command.
var helpText = map[string]string{
	"ACCEPT":      "ACCEPT <nick>[,-<nick>] | * — edit or show your +g caller-id list",
	"ADMIN":       "ADMIN — who runs this server",
	"AWAY":        "AWAY [:<message>] — mark yourself away, or back",
	"CHATHISTORY": "CHATHISTORY <LATEST|BEFORE|AFTER|AROUND|BETWEEN|TARGETS> ... — fetch history (draft/chathistory)",
	"HELP":        "HELP [<command>] — this help",
	"INFO":        "INFO — about this server",
	"INVITE":      "INVITE <nick> <channel> — invite; INVITE alone lists your invites",
	"ISON":        "ISON <nick>... — which nicks are online",
	"JOIN":        "JOIN <channel>[,<channel>] [<key>] — join channels",
	"KICK":        "KICK <channel> <nick> [:<reason>] — remove someone (channel operators)",
	"LINKS":       "LINKS — this server and its federation peers",
	"LIST":        "LIST [<channels>|<filters>] — list channels; filters: >n <n mask !mask C>m C<m T>m T<m",
	"LUSERS":      "LUSERS — user and channel counts",
	"MARKREAD":    "MARKREAD <target> [timestamp=...] — get or set your read marker (draft/read-marker)",
	"METADATA":    "METADATA <target> <GET|LIST|SET|CLEAR|SUB|UNSUB|SUBS|SYNC> ... — key/value metadata (draft/metadata-2)",
	"MODE":        "MODE <channel|nick> [<modes> [<args>]] — view or change modes",
	"MONITOR":     "MONITOR <+|-|C|L|S> [<nicks>] — be told when nicks come and go",
	"MOTD":        "MOTD — message of the day",
	"NAMES":       "NAMES [<channel>[,<channel>]] — who is in a channel",
	"NICK":        "NICK <nick> — change your nick",
	"NOTICE":      "NOTICE <target> :<text> — send a notice",
	"OPER":        "OPER <name> <password> — become an operator",
	"PART":        "PART <channel> [:<reason>] — leave a channel",
	"PRIVMSG":     "PRIVMSG <target> :<text> — send a message",
	"QUIT":        "QUIT [:<reason>] — disconnect",
	"REDACT":      "REDACT <target> <msgid> [:<reason>] — delete a message (draft/message-redaction)",
	"SETNAME":     "SETNAME :<realname> — change your realname (setname)",
	"STATS":       "STATS <u|m|l> — uptime, command counts, links (l for operators)",
	"TAGMSG":      "TAGMSG <target> — send only client tags (message-tags)",
	"TIME":        "TIME — the server's clock",
	"TOPIC":       "TOPIC <channel> [:<topic>] — view or set the topic",
	"VERSION":     "VERSION — server version and features",
	"WHO":         "WHO <mask> [o] [%<fields>[,<token>]] — list users (WHOX fields)",
	"WHOIS":       "WHOIS <nick> — about a user",
	"WHOWAS":      "WHOWAS <nick>[,<nick>] [<count>] — who used to have a nick",
	// operators
	"CONNECT": "CONNECT <peer> — (operators) link a federation peer now",
	"KILL":    "KILL <nick> :<reason> — (operators) disconnect a user",
	"REHASH":  "REHASH — (operators) re-read the MOTD and TLS certificate",
	"SQUIT":   "SQUIT <peer> [:<reason>] — (operators) drop a federation link and hold it down",
	"TRACE":   "TRACE — the connections on this server (all of them, for operators)",
	"WALLOPS": "WALLOPS :<text> — (operators) message everyone with +w",
}

func (s *Server) requireOper(c *Client) bool {
	if !c.hasMode('o') {
		c.SendNumeric(ERR_NOPRIVILEGES, ":Permission Denied- You're not an IRC operator")
		return false
	}
	return true
}

// serverVerb handles the verbs in this file; it reports false for others.
func (s *Server) serverVerb(c *Client, msg *Message) bool {
	switch msg.Command {
	case "ADMIN":
		c.SendNumeric(RPL_ADMINME, fmt.Sprintf("%s :Administrative info", s.name))
		c.SendNumeric(RPL_ADMINLOC1, fmt.Sprintf(":%s, a meshIRCd server", s.network))
		c.SendNumeric(RPL_ADMINLOC2, ":Federated IRC with DID identity")
		admin := s.admin
		if admin == "" {
			admin = "unset"
		}
		c.SendNumeric(RPL_ADMINEMAIL, ":"+admin)

	case "INFO":
		for _, l := range []string{
			fmt.Sprintf("meshIRCd %s", serverVersion),
			"Federated IRC with JSON-LD S2S, DID identity and discovery.",
			"Source: " + sourceURL,
			fmt.Sprintf("Up since %s", s.created.UTC().Format(time.RFC1123)),
		} {
			c.SendNumeric(RPL_INFO, ":"+l)
		}
		c.SendNumeric(RPL_ENDOFINFO, ":End of INFO list")

	case "LINKS":
		c.SendNumeric(RPL_LINKS, fmt.Sprintf("%s %s :0 %s", s.name, s.name, s.network))
		for _, p := range s.peerList() {
			if p.IsConnected() {
				c.SendNumeric(RPL_LINKS, fmt.Sprintf("%s %s :1 federation peer", p.Hostname, s.name))
			}
		}
		c.SendNumeric(RPL_ENDOFLINKS, "* :End of LINKS list")

	case "STATS":
		s.handleSTATS(c, msg)

	case "HELP":
		s.handleHELP(c, msg)

	case "USERS":
		c.SendNumeric(ERR_USERSDISABLED, ":USERS has been disabled")

	case "SUMMON":
		c.SendNumeric(ERR_SUMMONDISABLED, ":SUMMON has been disabled")

	case "WALLOPS":
		if !s.requireOper(c) {
			return true
		}
		if len(msg.Params) == 0 {
			c.SendNumeric(ERR_NEEDMOREPARAMS, "WALLOPS :Not enough parameters")
			return true
		}
		line := fmt.Sprintf(":%s WALLOPS :%s", c.Prefix(), msg.Trailing())
		s.mu.RLock()
		for _, cl := range s.clients {
			if cl.hasMode('w') {
				cl.Send(line)
			}
		}
		s.mu.RUnlock()

	case "REHASH":
		if !s.requireOper(c) {
			return true
		}
		c.SendNumeric(RPL_REHASHING, fmt.Sprintf("%s :Rehashing", s.reload.motdPath))
		s.loadMOTD()
		if s.reload.certPath != "" {
			if cert, err := tls.LoadX509KeyPair(s.reload.certPath, s.reload.keyPath); err != nil {
				c.sendFail("REHASH", "CERT_FAILED", "The TLS certificate did not load; the old one is kept")
				log.Printf("REHASH: certificate: %v", err)
			} else {
				s.reload.cert.Store(&cert)
			}
		}
		s.snotice(fmt.Sprintf("%s is rehashing the server", c.Nick()))

	case "CONNECT", "SQUIT":
		if !s.requireOper(c) {
			return true
		}
		if len(msg.Params) == 0 {
			c.SendNumeric(ERR_NEEDMOREPARAMS, msg.Command+" :Not enough parameters")
			return true
		}
		host := msg.Params[0]
		ok := false
		if s.federation != nil {
			if msg.Command == "CONNECT" {
				ok = s.federation.ConnectPeer(host)
			} else {
				ok = s.federation.SquitPeer(host)
			}
		}
		if !ok {
			c.SendNumeric(ERR_NOSUCHSERVER, fmt.Sprintf("%s :No such server", host))
			return true
		}
		s.snotice(fmt.Sprintf("%s used %s %s", c.Nick(), msg.Command, host))

	case "RESTART", "DIE":
		// The process is the service manager's to restart or stop; a
		// remote verb that ends the server is not offered.
		if s.requireOper(c) {
			c.SendNumeric(ERR_NOPRIVILEGES, fmt.Sprintf(":%s is disabled on this server; restart the service instead", msg.Command))
		}

	case "TRACE":
		s.handleTRACE(c)

	case "SERVLIST":
		c.SendNumeric(RPL_SERVLISTEND, "* * :End of service listing")

	case "SQUERY":
		name := "*"
		if len(msg.Params) > 0 {
			name = msg.Params[0]
		}
		c.SendNumeric(ERR_NOSUCHSERVICE, fmt.Sprintf("%s :No such service", name))

	default:
		return false
	}
	return true
}

func (s *Server) peerList() []*PeerConnection {
	if s.federation == nil {
		return nil
	}
	ps := s.federation.Peers()
	sort.Slice(ps, func(i, j int) bool { return ps[i].Hostname < ps[j].Hostname })
	return ps
}

func (s *Server) handleSTATS(c *Client, msg *Message) {
	letter := "*"
	if len(msg.Params) > 0 && msg.Params[0] != "" {
		letter = msg.Params[0][:1]
	}
	switch letter {
	case "u":
		up := time.Since(s.created)
		d := int(up.Hours()) / 24
		h, m, sec := int(up.Hours())%24, int(up.Minutes())%60, int(up.Seconds())%60
		c.SendNumeric(RPL_STATSUPTIME, fmt.Sprintf(":Server Up %d days %d:%02d:%02d", d, h, m, sec))
	case "m":
		s.cmdStats.mu.Lock()
		names := make([]string, 0, len(s.cmdStats.counts))
		for k := range s.cmdStats.counts {
			names = append(names, k)
		}
		sort.Strings(names)
		rows := make([]string, 0, len(names))
		for _, k := range names {
			v := s.cmdStats.counts[k]
			rows = append(rows, fmt.Sprintf("%s %d %d", k, v[0], v[1]))
		}
		s.cmdStats.mu.Unlock()
		for _, r := range rows {
			c.SendNumeric(RPL_STATSCOMMANDS, r)
		}
	case "l":
		if !c.hasMode('o') {
			c.SendNumeric(ERR_NOPRIVILEGES, ":Permission Denied- You're not an IRC operator")
			break
		}
		for _, p := range s.peerList() {
			state := "down"
			if p.IsConnected() {
				state = "up"
			}
			if p.held.Load() {
				state = "held"
			}
			c.SendNumeric(RPL_STATSLINKINFO, fmt.Sprintf("%s 0 0 0 0 0 :%s", p.Hostname, state))
		}
	}
	c.SendNumeric(RPL_ENDOFSTATS, fmt.Sprintf("%s :End of STATS report", letter))
}

func (s *Server) handleHELP(c *Client, msg *Message) {
	topic := "*"
	if len(msg.Params) > 0 {
		topic = strings.ToUpper(msg.Params[0])
	}
	if topic == "*" || topic == "INDEX" || topic == "COMMANDS" {
		names := make([]string, 0, len(helpText))
		for k := range helpText {
			names = append(names, k)
		}
		sort.Strings(names)
		c.SendNumeric(RPL_HELPSTART, "* :meshIRCd commands; HELP <command> for one")
		for i := 0; i < len(names); i += 8 {
			end := i + 8
			if end > len(names) {
				end = len(names)
			}
			c.SendNumeric(RPL_HELPTXT, "* :"+strings.Join(names[i:end], " "))
		}
		c.SendNumeric(RPL_ENDOFHELP, "* :End of /HELP")
		return
	}
	text, ok := helpText[topic]
	if !ok {
		c.SendNumeric(ERR_HELPNOTFOUND, fmt.Sprintf("%s :No help available on this topic", topic))
		return
	}
	c.SendNumeric(RPL_HELPSTART, fmt.Sprintf("%s :%s", topic, topic))
	c.SendNumeric(RPL_HELPTXT, fmt.Sprintf("%s :%s", topic, text))
	c.SendNumeric(RPL_ENDOFHELP, fmt.Sprintf("%s :End of /HELP", topic))
}

// handleTRACE lists connections: an operator sees everyone and the peers,
// others see themselves.
func (s *Server) handleTRACE(c *Client) {
	var who []*Client
	if c.hasMode('o') {
		s.mu.RLock()
		for _, cl := range s.clients {
			who = append(who, cl)
		}
		s.mu.RUnlock()
		sort.Slice(who, func(i, j int) bool { return who[i].Nick() < who[j].Nick() })
	} else {
		who = []*Client{c}
	}
	for _, cl := range who {
		num := RPL_TRACEUSER
		kind := "User"
		if cl.hasMode('o') {
			num, kind = RPL_TRACEOPERATOR, "Oper"
		}
		c.SendNumeric(num, fmt.Sprintf("%s users %s", kind, cl.Prefix()))
	}
	if c.hasMode('o') {
		for _, p := range s.peerList() {
			if p.IsConnected() {
				c.SendNumeric(RPL_TRACESERVER, fmt.Sprintf("Serv federation 0S 0C %s *!*@%s V1", p.Hostname, s.name))
			}
		}
	}
	c.SendNumeric(RPL_TRACEEND, fmt.Sprintf("%s %s :End of TRACE", s.name, serverVersion))
}
