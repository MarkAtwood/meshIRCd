package main

// IDENTITY PROVE: a user shows they control a DID by signing the server's
// challenge with its key. The DID URI is all that is sent; the key comes
// from the DID itself (did:key) or from its document, which the server
// resolves (did:web). See IDENTITY.md.
//
//	C: IDENTITY CHALLENGE
//	S: :server IDENTITY CHALLENGE :irc:<nick>@<server>:<unix-time>
//	C: IDENTITY PROVE <did> <signature>
//	S: :server IDENTITY VERIFIED <did>
//
// The signature is Ed25519 over the challenge's octets, multibase
// base58btc ("z...") or base64. A challenge is good for one attempt and five
// minutes, and names the nick and server it was issued for.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	maxDIDLen         = 255
	didResolveTimeout = 10 * time.Second
)

// verifiedDID is the DID c proved, or "".
func (c *Client) verifiedDID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.identityVerified {
		return c.did
	}
	return ""
}

// didKeys returns the Ed25519 keys that may sign for did.
func didKeys(ctx context.Context, raw string) ([]ed25519.PublicKey, error) {
	did, err := ParseDID(raw)
	if err != nil {
		return nil, err
	}
	switch did.Method {
	case DIDMethodKey:
		k, err := DeriveEd25519FromDIDKey(did)
		if err != nil {
			return nil, err
		}
		return []ed25519.PublicKey{k}, nil
	case DIDMethodWeb:
		doc, err := ResolveDIDDocument(ctx, did)
		if err != nil {
			return nil, err
		}
		var keys []ed25519.PublicKey
		for _, pk := range doc.PublicKey {
			if k, err := resolveVerificationMethod(doc, pk.ID); err == nil {
				keys = append(keys, k)
			}
		}
		if len(keys) == 0 {
			return nil, errors.New("the DID document lists no Ed25519 key")
		}
		return keys, nil
	}
	return nil, fmt.Errorf("unsupported DID method %q", did.Method)
}

func (s *Server) identityProve(c *Client, msg *Message) {
	if len(msg.Params) < 3 {
		c.sendFail("IDENTITY", "INVALID_PARAMS", "IDENTITY PROVE <did> <signature>", "PROVE")
		return
	}
	did, sigText := msg.Params[1], msg.Params[2]
	if len(did) > maxDIDLen || !strings.HasPrefix(did, "did:") {
		c.sendFail("IDENTITY", "INVALID_PARAMS", "That is not a DID", "PROVE")
		return
	}
	pending := s.challenges.Get(c)
	if pending == "" {
		c.sendFail("IDENTITY", "NO_CHALLENGE", "Ask for an IDENTITY CHALLENGE first", "PROVE")
		return
	}
	s.challenges.Clear(c) // one attempt per challenge, so a guess cannot be retried
	ch, err := ParseChallenge(pending)
	if err != nil || !ch.IsValid() || !ch.Matches(c.Nick(), s.name) {
		c.sendFail("IDENTITY", "NO_CHALLENGE", "The challenge has expired or was for another nick; ask again", "PROVE")
		return
	}
	sig, err := decodeProofValue(sigText)
	if err != nil || len(sig) != ed25519.SignatureSize {
		c.sendFail("IDENTITY", "INVALID_SIGNATURE", "The signature is not an Ed25519 signature", "PROVE")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), didResolveTimeout)
	defer cancel()
	keys, err := didKeys(ctx, did)
	if err != nil {
		c.sendFail("IDENTITY", "UNRESOLVABLE", "The DID could not be resolved: "+err.Error(), "PROVE")
		return
	}
	ok := false
	for _, k := range keys {
		if ed25519.Verify(k, []byte(pending), sig) {
			ok = true
			break
		}
	}
	if !ok {
		c.sendFail("IDENTITY", "INVALID_SIGNATURE", "The signature does not verify with the DID's key", "PROVE")
		return
	}

	c.mu.Lock()
	c.did = did
	c.identityVerified = true
	c.mu.Unlock()
	s.notifyIdentity(c, did)
	c.Send(fmt.Sprintf(":%s IDENTITY VERIFIED %s", s.name, did))
}

// notifyIdentity tells metadata subscribers and federation peers that c's
// identity is did ("" when cleared).
func (s *Server) notifyIdentity(c *Client, did string) {
	line := metadataLine(s.name, c.Nick(), identityKey, did)
	for _, m := range s.metadataAudience(c) {
		if m.wantsMetadata(identityKey) {
			m.Send(line)
		}
	}
	if s.federation != nil {
		s.federation.BroadcastIdentityUpdate(c, did)
	}
}

// clearIdentity forgets c's proved DID.
func (s *Server) clearIdentity(c *Client) {
	c.mu.Lock()
	had := c.identityVerified
	c.did, c.identityVerified = "", false
	c.mu.Unlock()
	if had {
		s.notifyIdentity(c, "")
	}
}
