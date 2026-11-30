package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

// prove runs CHALLENGE and PROVE for c with key, signing what sign returns
// for the challenge, and returns the reply lines.
func prove(t *testing.T, c *testClient, did string, key ed25519.PrivateKey, sign func(challenge string) string) []string {
	t.Helper()
	l := c.expectAfter("IDENTITY CHALLENGE", "IDENTITY CHALLENGE :")
	challenge := l[strings.Index(l, " :")+2:]
	return c.run("IDENTITY PROVE " + did + " z" + EncodeBase58(ed25519.Sign(key, []byte(sign(challenge)))))
}

func (tc *testClient) expectAfter(send, want string) string {
	tc.t.Helper()
	tc.send(send)
	return tc.expect(want)
}

func newDIDKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return CreateDIDKey(pub), priv
}

func TestIdentityProveDIDKey(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", "identity", "draft/metadata-2", "batch")
	b := register(t, s, "bob", "draft/metadata-2", "batch")
	b.run("METADATA * SUB identity")
	did, key := newDIDKey(t)

	got := prove(t, a, did, key, func(ch string) string { return ch })
	if !containsLine(got, ":irc.test IDENTITY VERIFIED "+did) {
		t.Fatalf("PROVE: %v", got)
	}
	b.expect("METADATA alice identity * :" + did)
	if got := b.run("WHOIS alice"); !containsLine(got, ":DID "+did) || !containsLine(got, ":Verified true") {
		t.Errorf("WHOIS: %v", got)
	}
	if got := b.run("METADATA alice GET identity"); !containsLine(got, " 761 bob alice identity * :"+did) {
		t.Errorf("GET: %v", got)
	}
	if len(did)+40 > maxLineLen {
		t.Errorf("a did:key no longer fits a line with room to spare")
	}

	// It cannot be set by METADATA, only cleared.
	if got := a.run("METADATA * SET identity :" + did); !containsLine(got, "KEY_NO_PERMISSION") {
		t.Errorf("METADATA SET identity: %v", got)
	}
	a.run("IDENTITY CLEAR")
	b.expect("METADATA alice identity * :")
	if got := b.run("WHOIS alice"); containsLine(got, ":DID ") {
		t.Errorf("after CLEAR: %v", got)
	}
}

func TestIdentityProveRefusals(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", "identity")
	did, key := newDIDKey(t)
	other, _ := newDIDKey(t)

	if got := a.run("IDENTITY PROVE " + did + " zabc"); !containsLine(got, "FAIL IDENTITY NO_CHALLENGE") {
		t.Errorf("without a challenge: %v", got)
	}
	// Signed the wrong text.
	if got := prove(t, a, did, key, func(string) string { return "something else" }); !containsLine(got, "INVALID_SIGNATURE") {
		t.Errorf("wrong text: %v", got)
	}
	// Someone else's DID with alice's key.
	if got := prove(t, a, other, key, func(ch string) string { return ch }); !containsLine(got, "INVALID_SIGNATURE") {
		t.Errorf("another DID: %v", got)
	}
	// A challenge is good for one attempt.
	a.send("IDENTITY CHALLENGE")
	a.expect("IDENTITY CHALLENGE :")
	a.run("IDENTITY PROVE " + did + " zbad")
	if got := a.run("IDENTITY PROVE " + did + " zbad"); !containsLine(got, "NO_CHALLENGE") {
		t.Errorf("second attempt on one challenge: %v", got)
	}
	if got := a.run("IDENTITY PROVE not-a-did zx"); !containsLine(got, "That is not a DID") {
		t.Errorf("not a DID: %v", got)
	}
}

func TestIdentityDIDFromPeers(t *testing.T) {
	if got := identityDID("did:key:z6Mkabc"); got != "did:key:z6Mkabc" {
		t.Errorf("string: %q", got)
	}
	if got := identityDID(map[string]interface{}{"id": "did:web:example.org"}); got != "did:web:example.org" {
		t.Errorf("an older server's document: %q", got)
	}
	for _, bad := range []interface{}{"not a did", "did:key:a b", nil, 42} {
		if got := identityDID(bad); got != "" {
			t.Errorf("%v gave %q", bad, got)
		}
	}
}
