package main

// SASL SCRAM-SHA-256 (RFC 5802, RFC 7677) over AUTHENTICATE, without
// channel binding. The exchange:
//
//	C: AUTHENTICATE SCRAM-SHA-256      S: AUTHENTICATE +
//	C: client-first (n,,n=user,r=..)   S: server-first (r=..,s=..,i=..)
//	C: client-final (c=biws,r=..,p=..) S: server-final (v=..)
//	C: AUTHENTICATE +                  S: 900, 903
//
// An unknown account is given a made-up salt so that the reply does not
// say which accounts exist; it fails at the proof like a wrong password.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
)

// saslMechanisms is the sasl capability's value and 908's list.
const saslMechanisms = "EXTERNAL,PLAIN,SCRAM-SHA-256"

type scramExchange struct {
	account         *Account // nil for an unknown name
	gs2Header       string
	clientFirstBare string
	serverFirst     string
	nonce           string
	done            bool // server-final sent; waiting for the client's "+"
}

// scramAttrs parses "k=v,k=v".
func scramAttrs(s string) map[byte]string {
	out := map[byte]string{}
	for _, part := range strings.Split(s, ",") {
		if len(part) >= 2 && part[1] == '=' {
			out[part[0]] = part[2:]
		}
	}
	return out
}

// scramName decodes a SCRAM username's "=2C" and "=3D".
func scramName(s string) string {
	return strings.NewReplacer("=2C", ",", "=3D", "=").Replace(s)
}

func (h *IRCv3Handler) scramFail(c *Client) {
	c.sasl = SASLSession{}
	c.SendNumeric(ERR_SASLFAIL, ":SASL authentication failed")
}

func (h *IRCv3Handler) authSCRAM(c *Client, data []byte) {
	x := c.sasl.scram
	if x == nil {
		h.scramFirst(c, data)
		return
	}
	if x.done {
		if len(data) != 0 {
			h.scramFail(c)
			return
		}
		account := x.account
		c.sasl = SASLSession{}
		h.completeAuth(c, account)
		return
	}
	h.scramFinal(c, x, data)
}

func (h *IRCv3Handler) scramFirst(c *Client, data []byte) {
	msg, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil {
		h.scramFail(c)
		return
	}
	m := string(msg)
	// gs2-header: "n,," or "n,a=authzid," (y/p would ask for channel binding)
	if !strings.HasPrefix(m, "n,") && !strings.HasPrefix(m, "y,") {
		h.scramFail(c)
		return
	}
	second := strings.IndexByte(m[2:], ',')
	if second < 0 {
		h.scramFail(c)
		return
	}
	header, bare := m[:2+second+1], m[2+second+1:]
	attrs := scramAttrs(bare)
	user, cnonce := scramName(attrs['n']), attrs['r']
	if user == "" || cnonce == "" || strings.ContainsAny(cnonce, ",") {
		h.scramFail(c)
		return
	}
	if authz := scramAttrs(header[2:])['a']; authz != "" && !strings.EqualFold(scramName(authz), user) {
		h.scramFail(c) // acting as another account is not offered
		return
	}

	x := &scramExchange{gs2Header: header, clientFirstBare: bare}
	salt, iter := make([]byte, 16), scramIterations
	if a := h.accounts.GetByName(user); a != nil && a.hasPassword() {
		x.account, salt, iter = a, a.Salt, a.Iter
	} else if _, err := rand.Read(salt); err != nil {
		h.scramFail(c)
		return
	}
	snonce := make([]byte, 18)
	if _, err := rand.Read(snonce); err != nil {
		h.scramFail(c)
		return
	}
	x.nonce = cnonce + base64.RawStdEncoding.EncodeToString(snonce)
	x.serverFirst = fmt.Sprintf("r=%s,s=%s,i=%d", x.nonce, base64.StdEncoding.EncodeToString(salt), iter)
	c.sasl.scram = x
	c.Send(fmt.Sprintf(":%s AUTHENTICATE %s", h.server.name, base64.StdEncoding.EncodeToString([]byte(x.serverFirst))))
}

func (h *IRCv3Handler) scramFinal(c *Client, x *scramExchange, data []byte) {
	msg, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil {
		h.scramFail(c)
		return
	}
	m := string(msg)
	pi := strings.LastIndex(m, ",p=")
	if pi < 0 {
		h.scramFail(c)
		return
	}
	withoutProof := m[:pi]
	attrs := scramAttrs(m)
	if attrs['r'] != x.nonce || attrs['c'] != base64.StdEncoding.EncodeToString([]byte(x.gs2Header)) {
		h.scramFail(c)
		return
	}
	proof, err := base64.StdEncoding.DecodeString(attrs['p'])
	if err != nil || len(proof) != sha256.Size || x.account == nil {
		h.scramFail(c)
		return
	}
	authMessage := x.clientFirstBare + "," + x.serverFirst + "," + withoutProof
	sig := hmacSHA256(x.account.StoredKey, authMessage)
	clientKey := make([]byte, sha256.Size)
	for i := range clientKey {
		clientKey[i] = proof[i] ^ sig[i]
	}
	stored := sha256.Sum256(clientKey)
	if subtle.ConstantTimeCompare(stored[:], x.account.StoredKey) != 1 {
		h.scramFail(c)
		return
	}
	serverSig := hmacSHA256(x.account.ServerKey, authMessage)
	x.done = true
	c.Send(fmt.Sprintf(":%s AUTHENTICATE %s", h.server.name, base64.StdEncoding.EncodeToString([]byte("v="+base64.StdEncoding.EncodeToString(serverSig)))))
}

