package main

// draft/account-registration (REGISTER, VERIFY) and soju.im/account-required.

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	minPasswordLen = 8
	maxPasswordLen = 300 // what fits in a REGISTER line

	registerBurst  = 10 // registrations allowed at once, server-wide
	registerPerMin = 10 // and refilled per minute
)

// registrationCapValue is draft/account-registration's CAP LS 302 value.
var registrationCapValue = fmt.Sprintf("before-connect,custom-account-name,min-password-length=%d,max-password-length=%d", minPasswordLen, maxPasswordLen)

// registerLimiter is a server-wide token bucket for REGISTER, so a script
// cannot mint accounts without bound.
type registerLimiter struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func (l *registerLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.last.IsZero() {
		l.tokens, l.last = registerBurst, now
	}
	l.tokens += now.Sub(l.last).Minutes() * registerPerMin
	if l.tokens > registerBurst {
		l.tokens = registerBurst
	}
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// loginAs logs c in to account, as SASL or REGISTER does.
func (s *Server) loginAs(c *Client, account *Account) {
	c.mu.Lock()
	c.account = account.Name
	c.did = account.DID
	c.mu.Unlock()
	c.SendNumeric(RPL_LOGGEDIN, fmt.Sprintf("%s %s :You are now logged in as %s", c.Prefix(), account.Name, account.Name))
	s.accountChanged(c)
}

func (s *Server) handleREGISTER(c *Client, msg *Message) {
	if !s.registrationOpen || !c.hasCap("draft/account-registration") {
		c.SendNumeric(ERR_UNKNOWNCOMMAND, "REGISTER :Unknown command")
		return
	}
	if len(msg.Params) < 3 {
		c.sendFail("REGISTER", "NEED_MORE_PARAMS", "Not enough parameters")
		return
	}
	nick := c.Nick()
	if nick == "" {
		c.sendFail("REGISTER", "NEED_NICK", "Send NICK before REGISTER", "*")
		return
	}
	name, email, password := msg.Params[0], msg.Params[1], msg.Params[2]
	if name == "*" {
		name = nick
	}
	if c.Account() != "" {
		c.sendFail("REGISTER", "ALREADY_AUTHENTICATED", "You are already logged in", name)
		return
	}
	if !isValidNick(name) {
		c.sendFail("REGISTER", "BAD_ACCOUNT_NAME", "An account name follows the rules for a nick", sanitizeParam(name))
		return
	}
	if len(password) < minPasswordLen {
		c.sendFail("REGISTER", "WEAK_PASSWORD", fmt.Sprintf("Use at least %d characters", minPasswordLen), name)
		return
	}
	if len(password) > maxPasswordLen {
		c.sendFail("REGISTER", "UNACCEPTABLE_PASSWORD", "That password is too long", name)
		return
	}
	if email == "*" {
		email = ""
	} else if !strings.Contains(email, "@") || strings.ContainsAny(email, " ,") {
		c.sendFail("REGISTER", "INVALID_EMAIL", "That is not an email address", name)
		return
	}
	if !s.registerLimit.allow() {
		c.sendFail("REGISTER", "TEMPORARILY_UNAVAILABLE", "Too many registrations; try again in a minute", name)
		return
	}

	account := &Account{Name: name, Email: email}
	account.setPassword(password)
	if err := s.ircv3.accounts.Create(account); err != nil {
		c.sendFail("REGISTER", "ACCOUNT_EXISTS", "That account name is taken", name)
		return
	}
	c.Send(fmt.Sprintf(":%s REGISTER SUCCESS %s :Account created", s.name, name))
	s.loginAs(c, account)
	s.snotice(fmt.Sprintf("%s registered the account %s", nick, name))
}

// handleVERIFY: no registration here ever awaits verification.
func (s *Server) handleVERIFY(c *Client, msg *Message) {
	if !s.registrationOpen || !c.hasCap("draft/account-registration") {
		c.SendNumeric(ERR_UNKNOWNCOMMAND, "VERIFY :Unknown command")
		return
	}
	name := "*"
	if len(msg.Params) > 0 {
		name = sanitizeParam(msg.Params[0])
	}
	c.sendFail("VERIFY", "INVALID_CODE", "No registration is waiting for verification", name)
}

// accountGate reports whether c may finish connection registration: with
// --require-account it must be logged in first. When it may not, it is
// told so, and may log in or REGISTER and try again.
func (s *Server) accountGate(c *Client) bool {
	if !s.requireAccount || c.Account() != "" {
		return true
	}
	c.sendFail("*", "ACCOUNT_REQUIRED", "Log in with SASL, or REGISTER an account, to connect to this server")
	return false
}
