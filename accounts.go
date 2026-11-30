package main

// Accounts: names, the DID a certificate or OIDC login binds, and for
// password accounts a SCRAM-SHA-256 verifier (RFC 5802, RFC 7677), so no
// password is stored. PLAIN is checked against the same verifier.
//
// The store is written to <data>/accounts.json (mode 0600) on every change
// when it has a path, so accounts survive a restart.

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const scramIterations = 4096 // RFC 7677's minimum

// Account is a registered or certificate-bound account.
type Account struct {
	Name    string    `json:"name"`
	DID     string    `json:"did,omitempty"`
	Email   string    `json:"email,omitempty"`
	Created time.Time `json:"created"`

	// SCRAM-SHA-256 verifier; empty for accounts without a password.
	Salt      []byte `json:"salt,omitempty"`
	Iter      int    `json:"iter,omitempty"`
	StoredKey []byte `json:"stored_key,omitempty"`
	ServerKey []byte `json:"server_key,omitempty"`
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func saltedPassword(password string, salt []byte, iter int) []byte {
	k, err := pbkdf2.Key(sha256.New, password, salt, iter, sha256.Size)
	if err != nil {
		panic("pbkdf2 with SHA-256 cannot fail for these sizes: " + err.Error())
	}
	return k
}

// setPassword replaces a's verifier with one for password.
func (a *Account) setPassword(password string) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	sp := saltedPassword(password, salt, scramIterations)
	clientKey := hmacSHA256(sp, "Client Key")
	stored := sha256.Sum256(clientKey)
	a.Salt, a.Iter, a.StoredKey, a.ServerKey = salt, scramIterations, stored[:], hmacSHA256(sp, "Server Key")
}

func (a *Account) hasPassword() bool { return len(a.StoredKey) > 0 }

// checkPassword verifies password against the verifier in constant time.
func (a *Account) checkPassword(password string) bool {
	if !a.hasPassword() {
		return false
	}
	clientKey := hmacSHA256(saltedPassword(password, a.Salt, a.Iter), "Client Key")
	stored := sha256.Sum256(clientKey)
	return subtle.ConstantTimeCompare(stored[:], a.StoredKey) == 1
}

// AccountStore manages user accounts.
type AccountStore struct {
	mu       sync.RWMutex
	accounts map[string]*Account // lowercase account name -> account
	byDID    map[string]*Account // did -> account
	path     string              // where to persist; empty keeps them in memory
}

func newAccountStore() *AccountStore {
	return &AccountStore{
		accounts: make(map[string]*Account),
		byDID:    make(map[string]*Account),
	}
}

// load reads the store from path and keeps writing there.
func (s *AccountStore) load(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.path = path
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []*Account
	if err := json.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, a := range list {
		s.accounts[strings.ToLower(a.Name)] = a
		if a.DID != "" {
			s.byDID[a.DID] = a
		}
	}
	return nil
}

// saveLocked writes the store; s.mu must be held.
func (s *AccountStore) saveLocked() {
	if s.path == "" {
		return
	}
	list := make([]*Account, 0, len(s.accounts))
	for _, a := range s.accounts {
		list = append(list, a)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		log.Printf("accounts: encode: %v", err)
		return
	}
	tmp := s.path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err == nil {
		err = os.WriteFile(tmp, data, 0o600)
		if err == nil {
			err = os.Rename(tmp, s.path)
		}
		if err != nil {
			log.Printf("accounts: write %s: %v", s.path, err)
		}
	}
}

// Register adds account, replacing any of the same name.
func (s *AccountStore) Register(account *Account) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if account.Created.IsZero() {
		account.Created = time.Now()
	}
	s.accounts[strings.ToLower(account.Name)] = account
	if account.DID != "" {
		s.byDID[account.DID] = account
	}
	s.saveLocked()
}

var errAccountExists = errors.New("account exists")

// Create adds account only if its name is free.
func (s *AccountStore) Create(account *Account) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(account.Name)
	if _, taken := s.accounts[key]; taken {
		return errAccountExists
	}
	account.Created = time.Now()
	s.accounts[key] = account
	if account.DID != "" {
		s.byDID[account.DID] = account
	}
	s.saveLocked()
	return nil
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

// RegisterOrGet returns the account bound to account.DID, or creates one.
// A new account never takes a name already in use: it would hand the new
// key holder that account's identity, and with it the DM history and read
// markers keyed to it. A taken name gets a suffix from the DID.
func (s *AccountStore) RegisterOrGet(account *Account) *Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing := s.byDID[account.DID]; existing != nil {
		return existing
	}
	name := account.Name
	if _, taken := s.accounts[strings.ToLower(name)]; taken {
		sum := sha256.Sum256([]byte(account.DID))
		name = fmt.Sprintf("%s-%x", name, sum[:3])
	}
	account.Name = name
	account.Created = time.Now()
	s.accounts[strings.ToLower(name)] = account
	if account.DID != "" {
		s.byDID[account.DID] = account
	}
	s.saveLocked()
	return account
}
