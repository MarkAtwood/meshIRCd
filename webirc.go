package main

// WEBIRC (ircv3-webirc): a trusted gateway passes on its user's address.
// Hosts here are always cloaked, so the address is not shown; it is what
// the DCC relay dials and checks, which must be the user's and not the
// gateway's.

import (
	"crypto/subtle"
	"net"
	"strings"
)

// peerIP is the address c's user really connects from.
func (c *Client) peerIP() net.IP {
	c.mu.RLock()
	ip := c.realIP
	c.mu.RUnlock()
	if ip != nil {
		return ip
	}
	return tcpIP(c.conn.RemoteAddr())
}

// viaGateway reports whether c came through a WebIRC gateway.
func (c *Client) viaGateway() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.realIP != nil
}

// handleWEBIRC is WEBIRC <password> <gateway> <hostname> <ip> [:<flags>].
// It must be the first command on the connection.
func (s *Server) handleWEBIRC(c *Client, msg *Message) {
	refuse := func(why string) {
		c.sendFail("WEBIRC", "INVALID_PASSWORD", why)
		s.removeClient(c)
	}
	if s.webircPassword == "" {
		refuse("WEBIRC is not accepted here")
		return
	}
	if c.registered || c.seenCommands > 1 {
		// An ordinary client that sent it late keeps its connection.
		c.sendFail("WEBIRC", "COMMAND_INVALID", "WEBIRC must be the first command")
		return
	}
	if len(msg.Params) < 4 {
		refuse("WEBIRC needs a password, gateway, hostname and IP")
		return
	}
	if subtle.ConstantTimeCompare([]byte(msg.Params[0]), []byte(s.webircPassword)) != 1 {
		refuse("Bad WEBIRC password")
		return
	}
	ip := net.ParseIP(strings.TrimPrefix(msg.Params[3], "0")) // a leading 0 guards an IPv6 address starting with ':'
	if ip == nil {
		ip = net.ParseIP(msg.Params[3])
	}
	if ip == nil {
		refuse("WEBIRC IP is not an address")
		return
	}
	secure := false
	if len(msg.Params) > 4 {
		for _, f := range strings.Fields(msg.Params[4]) {
			if f == "secure" {
				secure = true
			}
		}
	}
	c.mu.Lock()
	c.realIP = ip
	c.webircInsecure = !secure // the user's leg to the gateway is not TLS
	c.mu.Unlock()
}
