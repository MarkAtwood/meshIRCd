package main

import (
	"crypto/sha256"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
)

// scramLogin runs the client side of SCRAM-SHA-256 and reports whether the
// server accepted it (903) and its signature checked out.
func scramLogin(t *testing.T, c *testClient, user, password string) bool {
	t.Helper()
	c.send("AUTHENTICATE SCRAM-SHA-256")
	c.expect("AUTHENTICATE +")
	cnonce := "rOprNGfwEbeRWgbNEkqO"
	bare := "n=" + user + ",r=" + cnonce
	c.send("AUTHENTICATE " + base64.StdEncoding.EncodeToString([]byte("n,,"+bare)))
	l := c.expect("AUTHENTICATE ")
	sf, err := base64.StdEncoding.DecodeString(l[strings.LastIndex(l, " ")+1:])
	if err != nil {
		t.Fatalf("server-first: %q", l)
	}
	attrs := scramAttrs(string(sf))
	if !strings.HasPrefix(attrs['r'], cnonce) {
		t.Fatalf("server nonce does not extend ours: %q", sf)
	}
	salt, _ := base64.StdEncoding.DecodeString(attrs['s'])
	iter := 0
	for _, ch := range attrs['i'] {
		iter = iter*10 + int(ch-'0')
	}
	sp := saltedPassword(password, salt, iter)
	clientKey := hmacSHA256(sp, "Client Key")
	stored := sha256.Sum256(clientKey)
	withoutProof := "c=biws,r=" + attrs['r']
	authMessage := bare + "," + string(sf) + "," + withoutProof
	sig := hmacSHA256(stored[:], authMessage)
	proof := make([]byte, len(clientKey))
	for i := range proof {
		proof[i] = clientKey[i] ^ sig[i]
	}
	c.send("AUTHENTICATE " + base64.StdEncoding.EncodeToString([]byte(withoutProof+",p="+base64.StdEncoding.EncodeToString(proof))))
	l = c.expect(" ")
	if strings.Contains(l, " 904 ") {
		return false
	}
	final, _ := base64.StdEncoding.DecodeString(l[strings.LastIndex(l, " ")+1:])
	wantSig := hmacSHA256(hmacSHA256(sp, "Server Key"), authMessage)
	if string(final) != "v="+base64.StdEncoding.EncodeToString(wantSig) {
		t.Fatalf("server signature wrong: %q", final)
	}
	c.send("AUTHENTICATE +")
	c.expect(" 903 ")
	return true
}

func TestSCRAMSHA256(t *testing.T) {
	s := testServer(t)
	addAccount(s, "alice", "correct horse")
	a := register(t, s, "alice", "sasl")
	if !scramLogin(t, a, "alice", "correct horse") {
		t.Fatal("SCRAM with the right password failed")
	}
	if got := a.run("WHOIS alice"); !containsLine(got, " 330 alice alice alice ") {
		t.Errorf("not logged in after SCRAM: %v", got)
	}
	b := register(t, s, "bob", "sasl")
	if scramLogin(t, b, "alice", "wrong") {
		t.Error("SCRAM accepted a wrong password")
	}
	c := register(t, s, "carol", "sasl")
	if scramLogin(t, c, "nobody", "whatever") {
		t.Error("SCRAM accepted an unknown account")
	}
	ls := connect(t, s)
		if l := ls.capLS(); !strings.Contains(l, "sasl=EXTERNAL,PLAIN,SCRAM-SHA-256") {
		t.Errorf("LS: %q", l)
	}
}

func TestPasswordsAreNotStored(t *testing.T) {
	a := &Account{Name: "x"}
	a.setPassword("hunter2hunter2")
	if !a.checkPassword("hunter2hunter2") || a.checkPassword("hunter3hunter3") {
		t.Fatal("checkPassword")
	}
	for _, field := range [][]byte{a.Salt, a.StoredKey, a.ServerKey} {
		if strings.Contains(string(field), "hunter2") {
			t.Fatal("password visible in the verifier")
		}
	}
}

func TestREGISTER(t *testing.T) {
	s := testServer(t)
	path := filepath.Join(t.TempDir(), "accounts.json")
	if err := s.ircv3.accounts.load(path); err != nil {
		t.Fatal(err)
	}
	b := register(t, s, "bob", "account-notify")
	a := register(t, s, "alice", "draft/account-registration")
	if got := a.run("REGISTER * * short"); !containsLine(got, "FAIL REGISTER WEAK_PASSWORD alice") {
		t.Errorf("weak: %v", got)
	}
	got := a.run("REGISTER * alice@example.org :a long enough password")
	if !containsLine(got, "REGISTER SUCCESS alice :") || !containsLine(got, " 900 alice ") {
		t.Fatalf("REGISTER: %v", got)
	}
	b.expect("ACCOUNT alice") // logged in, so account-notify fires
	if got := a.run("REGISTER other * :another password"); !containsLine(got, "ALREADY_AUTHENTICATED") {
		t.Errorf("second REGISTER: %v", got)
	}
	c := register(t, s, "carol", "draft/account-registration")
	if got := c.run("REGISTER alice * :yet another one"); !containsLine(got, "FAIL REGISTER ACCOUNT_EXISTS alice") {
		t.Errorf("taken: %v", got)
	}
	if got := c.run("REGISTER bad!name * :yet another one"); !containsLine(got, "BAD_ACCOUNT_NAME") {
		t.Errorf("bad name: %v", got)
	}
	if got := c.run("VERIFY alice 1234"); !containsLine(got, "FAIL VERIFY INVALID_CODE alice") {
		t.Errorf("VERIFY: %v", got)
	}

	// It persisted, and a fresh store logs in with PLAIN.
	fresh := newAccountStore()
	if err := fresh.load(path); err != nil {
		t.Fatal(err)
	}
	if acct := fresh.GetByName("alice"); acct == nil || !acct.checkPassword("a long enough password") || acct.Email != "alice@example.org" {
		t.Fatalf("not persisted: %+v", acct)
	}

	// Before connection registration (before-connect).
	early := connect(t, s)
	early.send("CAP LS 302")
	early.send("CAP REQ :draft/account-registration")
	early.expect(" ACK ")
	early.send("NICK dave")
	early.send("REGISTER * * :dave's password")
	early.expect("REGISTER SUCCESS dave")
}

func TestRegistrationClosed(t *testing.T) {
	s := testServer(t)
	s.registrationOpen = false
	c := connect(t, s)
		if l := c.capLS(); strings.Contains(l, "account-registration") {
		t.Errorf("closed registration still offered: %q", l)
	}
}

func TestAccountRequired(t *testing.T) {
	s := testServer(t)
	s.requireAccount = true
	addAccount(s, "alice", "a long password")
	c := connect(t, s)
		if l := c.capLS(); !strings.Contains(l, "soju.im/account-required") {
		t.Errorf("LS: %q", l)
	}
	c.send("CAP REQ :sasl")
	c.expect(" ACK ")
	c.send("NICK alice")
	c.send("USER alice 0 * :a")
	c.send("CAP END")
	c.expect("FAIL * ACCOUNT_REQUIRED")
	if got := c.sync(); containsLine(got, " 001 ") {
		t.Fatalf("registered without an account: %v", got)
	}
	c.send("AUTHENTICATE PLAIN")
	c.expect("AUTHENTICATE +")
	c.send("AUTHENTICATE " + base64.StdEncoding.EncodeToString([]byte("alice\x00alice\x00a long password")))
	c.expect(" 903 ")
	c.send("CAP END")
	c.expect(" 001 ")
	if l := c.expect(" 005 "); l == "" {
		t.Fatal("no 005")
	}
}

func TestEXTERNALCannotTakeAnAccountName(t *testing.T) {
	st := newAccountStore()
	owner := &Account{Name: "alice"}
	owner.setPassword("alice's password")
	st.Register(owner)
	got := st.RegisterOrGet(&Account{Name: "alice", DID: "did:key:zMallory"})
	if strings.EqualFold(got.Name, "alice") {
		t.Fatalf("a new certificate took the account name alice")
	}
	if st.GetByName("alice") != owner {
		t.Fatal("alice's account was replaced")
	}
	if again := st.RegisterOrGet(&Account{Name: "whatever", DID: "did:key:zMallory"}); again != got {
		t.Fatal("the same DID did not find its account again")
	}
}
