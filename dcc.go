package main

// DCC through a server relay (bead ircd-a9au.42).
//
// meshIRCd cloaks every host as the server name, but a DCC offer carries the
// offerer's own address, so passing one through would undo the cloak and
// have the receiver connect wherever the message said. In relay mode the
// server rewrites each DCC SEND/SSEND/CHAT/SCHAT offer to one of its own
// ports. When the receiver connects there, the server dials the offerer at
// the address its IRC connection really comes from (the address in the
// message is ignored), using the port it named, and splices the two
// connections. Neither side learns the other's IP.
//
// RESUME and ACCEPT, which name the offer by port, are translated between
// the relay port and the offerer's port. A passive offer (port 0) has only
// its address replaced; the receiver's answering offer is itself relayed.
// DCC to a channel, to a federated user, to or from a Tor connection, and of
// any other DCC type is not sent, and the sender is told why.

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dccModeRelay       = "relay"
	dccModePassthrough = "passthrough"
	dccModeRefuse      = "refuse"

	dccOfferTTL       = 2 * time.Minute // how long a relay port waits for the receiver
	dccDialTimeout    = 30 * time.Second
	dccIdleTimeout    = 5 * time.Minute
	dccMaxPerClient   = 4
	dccMaxTotal       = 128
	dccMinOffererPort = 1024
)

// DCCRelay holds the relay's configuration and its open offers.
type DCCRelay struct {
	mode     string
	host     string // advertised address; empty means the receiver's local address
	portMin  int    // 0: any free port
	portMax  int
	listenIP string // where relay ports listen; empty means all interfaces
	// allowLoopback lets the relay dial 127.0.0.1; only tests set it.
	allowLoopback bool

	mu     sync.Mutex
	offers map[int]*dccOffer // relay port -> offer
}

type dccOffer struct {
	relay     *DCCRelay
	ln        net.Listener
	relayPort int
	origPort  int
	from, to  *Client // from offered; to may connect
	dialAddr  string  // from's real IP and its offered port
}

func newDCCRelay(mode, host, ports string) (*DCCRelay, error) {
	r := &DCCRelay{mode: mode, host: host, offers: make(map[int]*dccOffer)}
	switch mode {
	case dccModeRelay, dccModePassthrough, dccModeRefuse:
	default:
		return nil, fmt.Errorf("dcc mode %q: want relay, passthrough or refuse", mode)
	}
	if ports != "" {
		lo, hi, ok := strings.Cut(ports, "-")
		if !ok {
			hi = lo
		}
		var err1, err2 error
		r.portMin, err1 = strconv.Atoi(lo)
		r.portMax, err2 = strconv.Atoi(hi)
		if err1 != nil || err2 != nil || r.portMin < 1 || r.portMax > 65535 || r.portMin > r.portMax {
			return nil, fmt.Errorf("dcc ports %q: want N or N-M", ports)
		}
	}
	return r, nil
}

// ctcpDCC splits a DCC CTCP body into its arguments, honouring a quoted
// filename. ok is false when text is not a DCC CTCP.
func ctcpDCC(text string) (args []string, ok bool) {
	if !strings.HasPrefix(text, "\x01") {
		return nil, false
	}
	body := strings.TrimSuffix(text[1:], "\x01")
	if len(body) < 4 || !strings.EqualFold(body[:4], "DCC ") {
		return nil, false
	}
	rest := strings.TrimLeft(body[4:], " ")
	for rest != "" {
		var tok string
		if rest[0] == '"' {
			end := strings.IndexByte(rest[1:], '"')
			if end < 0 {
				tok, rest = rest, ""
			} else {
				tok, rest = rest[:end+2], rest[end+2:]
			}
		} else if sp := strings.IndexByte(rest, ' '); sp >= 0 {
			tok, rest = rest[:sp], rest[sp:]
		} else {
			tok, rest = rest, ""
		}
		args = append(args, tok)
		rest = strings.TrimLeft(rest, " ")
	}
	return args, len(args) > 0
}

func formatDCC(args []string) string {
	return "\x01DCC " + strings.Join(args, " ") + "\x01"
}

// dccIP renders ip as a DCC address: a decimal integer for IPv4, the text
// form for IPv6.
func dccIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return strconv.FormatUint(uint64(v4[0])<<24|uint64(v4[1])<<16|uint64(v4[2])<<8|uint64(v4[3]), 10)
	}
	return ip.String()
}

// tcpIP returns the IP of a TCP address, or nil.
func tcpIP(a net.Addr) net.IP {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.IP
	}
	return nil
}

// dialable reports whether the relay may connect to ip: never the server's
// own loopback (where a Tor connection appears to come from, and where local
// services listen), nor an unspecified or multicast address.
func dialable(ip net.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast()
}

// advertised returns the address the receiver should connect to.
func (r *DCCRelay) advertised(to *Client) (net.IP, error) {
	if r.host != "" {
		if ip := net.ParseIP(r.host); ip != nil {
			return ip, nil
		}
		ips, err := net.LookupIP(r.host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("the relay address %s does not resolve", r.host)
		}
		return ips[0], nil
	}
	if to.viaGateway() {
		// Through a WebIRC gateway: the address the gateway reached us on
		// says nothing about what its user can reach.
		return nil, errors.New("the server has no relay address it can give this receiver (set -dcc-host)")
	}
	local, remote := tcpIP(to.conn.LocalAddr()), tcpIP(to.conn.RemoteAddr())
	if local == nil || local.IsUnspecified() || (local.IsLoopback() && (remote == nil || !remote.IsLoopback())) {
		return nil, errors.New("the server has no relay address it can give this receiver (set -dcc-host)")
	}
	return local, nil
}

func (r *DCCRelay) listen() (net.Listener, int, error) {
	if r.portMin == 0 {
		ln, err := net.Listen("tcp", net.JoinHostPort(r.listenIP, "0"))
		if err != nil {
			return nil, 0, err
		}
		return ln, ln.Addr().(*net.TCPAddr).Port, nil
	}
	for p := r.portMin; p <= r.portMax; p++ {
		r.mu.Lock()
		_, busy := r.offers[p]
		r.mu.Unlock()
		if busy {
			continue
		}
		if ln, err := net.Listen("tcp", net.JoinHostPort(r.listenIP, strconv.Itoa(p))); err == nil {
			return ln, p, nil
		}
	}
	return nil, 0, errors.New("every relay port is in use")
}

// rewrite returns the DCC text to deliver from from to to, or an error saying
// why it is not sent.
func (r *DCCRelay) rewrite(from, to *Client, args []string) (string, error) {
	if r.mode == dccModeRefuse {
		return "", errors.New("this server does not carry DCC")
	}
	if from.noDCC || to.noDCC {
		return "", errors.New("DCC is not available over Tor")
	}
	kind := strings.ToUpper(args[0])
	switch kind {
	case "SEND", "SSEND", "CHAT", "SCHAT":
		if len(args) < 4 {
			return "", errors.New("malformed DCC offer")
		}
		port, err := strconv.Atoi(args[3])
		if err != nil || port < 0 || port > 65535 {
			return "", errors.New("malformed DCC port")
		}
		ip, err := r.advertised(to)
		if err != nil {
			return "", err
		}
		out := append([]string(nil), args...)
		out[2] = dccIP(ip)
		if port == 0 {
			return formatDCC(out), nil // passive: the answering offer is relayed
		}
		o, err := r.open(from, to, port)
		if err != nil {
			return "", err
		}
		out[3] = strconv.Itoa(o.relayPort)
		return formatDCC(out), nil

	case "RESUME", "ACCEPT":
		// RESUME goes receiver -> offerer and names the relay port;
		// ACCEPT goes offerer -> receiver and names the offerer's port.
		if len(args) < 3 {
			return "", errors.New("malformed DCC " + kind)
		}
		port, err := strconv.Atoi(args[2])
		if err != nil {
			return "", errors.New("malformed DCC port")
		}
		if port == 0 {
			return formatDCC(args), nil // passive, carried by token
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, o := range r.offers {
			if kind == "RESUME" && o.relayPort == port && o.from == to && o.to == from {
				out := append([]string(nil), args...)
				out[2] = strconv.Itoa(o.origPort)
				return formatDCC(out), nil
			}
			if kind == "ACCEPT" && o.origPort == port && o.from == from && o.to == to {
				out := append([]string(nil), args...)
				out[2] = strconv.Itoa(o.relayPort)
				return formatDCC(out), nil
			}
		}
		return "", errors.New("no relayed offer matches this DCC " + kind)
	}
	return "", fmt.Errorf("DCC %s is not relayed", kind)
}

// open starts a relay port for an offer from from to to.
func (r *DCCRelay) open(from, to *Client, origPort int) (*dccOffer, error) {
	ip := from.peerIP()
	if !dialable(ip) && !(r.allowLoopback && ip != nil && ip.IsLoopback()) {
		return nil, errors.New("the relay cannot reach your client")
	}
	if origPort < dccMinOffererPort {
		return nil, errors.New("the offered port is reserved")
	}
	r.mu.Lock()
	mine := 0
	for _, o := range r.offers {
		if o.from == from {
			mine++
		}
	}
	full := mine >= dccMaxPerClient || len(r.offers) >= dccMaxTotal
	r.mu.Unlock()
	if full {
		return nil, errors.New("too many DCC offers are open")
	}

	ln, port, err := r.listen()
	if err != nil {
		log.Printf("dcc relay: listen: %v", err)
		return nil, errors.New("the relay has no free port")
	}
	o := &dccOffer{relay: r, ln: ln, relayPort: port, origPort: origPort, from: from, to: to,
		dialAddr: net.JoinHostPort(ip.String(), strconv.Itoa(origPort))}
	r.mu.Lock()
	r.offers[port] = o
	r.mu.Unlock()
	go o.serve()
	return o, nil
}

func (o *dccOffer) close() {
	o.ln.Close()
	o.relay.mu.Lock()
	if o.relay.offers[o.relayPort] == o {
		delete(o.relay.offers, o.relayPort)
	}
	o.relay.mu.Unlock()
}

// serve waits for the receiver, then dials the offerer and splices. A
// connection from any address but the receiver's own is turned away, so a
// third party cannot take the transfer.
func (o *dccOffer) serve() {
	defer o.close()
	deadline := time.Now().Add(dccOfferTTL)
	want := o.to.peerIP()
	for {
		if tl, ok := o.ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(deadline)
		}
		in, err := o.ln.Accept()
		if err != nil {
			return // expired or closed
		}
		if got := tcpIP(in.RemoteAddr()); want != nil && !got.Equal(want) {
			in.Close()
			continue
		}
		o.ln.Close() // one transfer per offer
		out, err := net.DialTimeout("tcp", o.dialAddr, dccDialTimeout)
		if err != nil {
			log.Printf("dcc relay: offerer %s unreachable: %v", o.from.Nick(), err)
			in.Close()
			return
		}
		splice(in, out)
		return
	}
}

// splice copies both ways until either side closes or both are idle for
// dccIdleTimeout.
func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			_ = src.SetReadDeadline(time.Now().Add(dccIdleTimeout))
			n, err := src.Read(buf)
			if n > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(dccIdleTimeout))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		// Half-close so the far side sees EOF, then let the other copy end.
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

// dropClient closes every offer to or from c.
func (r *DCCRelay) dropClient(c *Client) {
	r.mu.Lock()
	var mine []*dccOffer
	for _, o := range r.offers {
		if o.from == c || o.to == c {
			mine = append(mine, o)
		}
	}
	r.mu.Unlock()
	for _, o := range mine {
		o.close()
	}
}

// filterDCC applies the DCC policy to a PRIVMSG/NOTICE text from c. to is the
// local recipient, or nil for a channel or federated target. It returns the
// text to deliver and whether to deliver it; when not, c has been told why.
func (s *Server) filterDCC(c, to *Client, target, cmd, text string) (string, bool) {
	args, isDCC := ctcpDCC(text)
	if !isDCC || s.dcc.mode == dccModePassthrough {
		return text, true
	}
	var out string
	var err error
	if to == nil {
		err = errors.New("DCC goes to one local user, not a channel or another server")
	} else {
		out, err = s.dcc.rewrite(c, to, args)
	}
	if err != nil {
		c.Send(fmt.Sprintf(":%s NOTICE %s :DCC %s to %s was not sent: %s", s.name, c.Nick(), strings.ToUpper(args[0]), target, err))
		return "", false
	}
	return out, true
}
