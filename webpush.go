package main

// soju.im/webpush: a logged-in client registers a Web Push subscription,
// and the server pushes it one IRC line, encrypted to the client's keys
// (RFC 8291, aes128gcm) and signed with the server's VAPID key (RFC 8292),
// for each thing the user would want to be woken for: a private message, a
// channel message naming them, an invite, and a moved read marker (so other
// devices clear what was read).
//
// The push service sees the endpoint, the time, a body padded to a fixed
// size, the urgency and the VAPID key: not the text, the sender or the
// channel. The server POSTs to a URL a client chose, so its HTTP client
// refuses to connect to loopback, private, link-local and other non-global
// addresses, checked at connect time so DNS cannot point it inward.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	pushTTL           = 7 * 24 * 3600 // seconds a push service keeps an undelivered push
	pushPadTo         = 1024          // every plaintext is padded to this
	pushRecordSize    = 4096
	pushTimeout       = 30 * time.Second
	pushMaxPerAccount = 10
	pushMaxText       = 400
	vapidLifetime     = 12 * time.Hour // under RFC 8292's 24
)

var b64url = base64.RawURLEncoding

// decodeB64URL takes base64url, padded or not.
func decodeB64URL(s string) ([]byte, error) {
	return b64url.DecodeString(strings.TrimRight(s, "="))
}

// pushEncrypt is RFC 8291's aes128gcm encryption of plaintext to a user
// agent's p256dh key and auth secret, with the given ephemeral key and salt
// (random in use; fixed in the RFC's test vector).
func pushEncrypt(plaintext, uaPublic, authSecret []byte, as *ecdh.PrivateKey, salt []byte, padTo int) ([]byte, error) {
	ua, err := ecdh.P256().NewPublicKey(uaPublic)
	if err != nil {
		return nil, fmt.Errorf("p256dh: %w", err)
	}
	if len(authSecret) != 16 || len(salt) != 16 {
		return nil, errors.New("auth secret and salt are 16 octets")
	}
	secret, err := as.ECDH(ua)
	if err != nil {
		return nil, err
	}
	asPublic := as.PublicKey().Bytes()
	keyInfo := append(append([]byte("WebPush: info\x00"), uaPublic...), asPublic...)
	ikm, err := hkdf.Key(sha256.New, secret, authSecret, string(keyInfo), 32)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, err
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	// One record: the plaintext, the last-record delimiter, zero padding.
	record := append(append([]byte{}, plaintext...), 0x02)
	if pad := padTo - len(record); pad > 0 {
		record = append(record, make([]byte, pad)...)
	}
	if len(record)+16 > pushRecordSize {
		return nil, errors.New("push too long for one record")
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	header := make([]byte, 0, 86)
	header = append(header, salt...)
	header = binary.BigEndian.AppendUint32(header, pushRecordSize)
	header = append(header, byte(len(asPublic)))
	header = append(header, asPublic...)
	return gcm.Seal(header, nonce, record, nil), nil
}

// vapidAuthorization is RFC 8292's Authorization header for audience.
func vapidAuthorization(key *ecdsa.PrivateKey, audience, subject string, expires time.Time) (string, error) {
	head := b64url.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`))
	claims, _ := json.Marshal(map[string]any{"aud": audience, "exp": expires.Unix(), "sub": subject})
	signing := head + "." + b64url.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	pub, err := key.PublicKey.ECDH()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("vapid t=%s.%s, k=%s", signing, b64url.EncodeToString(sig), b64url.EncodeToString(pub.Bytes())), nil
}

// globalOnly refuses connections to addresses that are not on the public
// internet, so a client cannot point the server at its own network.
func globalOnly(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() ||
		(ip.To4() != nil && ip.To4()[0] == 100 && ip.To4()[1]&0xc0 == 64) { // 100.64/10, carrier-grade NAT
		return fmt.Errorf("push endpoint %s is not a public address", host)
	}
	return nil
}

type pushSubscription struct {
	Endpoint string `json:"endpoint"`
	P256dh   string `json:"p256dh"`
	Auth     string `json:"auth"`
	Tags     bool   `json:"tags"` // the registering client had message-tags and server-time
}

// WebPush holds the VAPID key and every account's subscriptions.
type WebPush struct {
	server  *Server
	vapid   *ecdsa.PrivateKey
	public  string // VAPID public key, base64url, for ISUPPORT
	subject string
	client  *http.Client
	path    string

	mu   sync.Mutex
	subs map[string][]pushSubscription // lowercase account -> subscriptions
}

// newWebPush loads or makes the VAPID key and the subscriptions in dir;
// dir "" keeps everything in memory.
func newWebPush(s *Server, dir string) (*WebPush, error) {
	w := &WebPush{server: s, subs: map[string][]pushSubscription{}, subject: "https://" + s.name + "/"}
	var err error
	if dir != "" {
		w.path = filepath.Join(dir, "webpush.json")
		w.vapid, err = loadOrMakeKey(filepath.Join(dir, "vapid.pem"))
		if data, rerr := os.ReadFile(w.path); rerr == nil {
			if jerr := json.Unmarshal(data, &w.subs); jerr != nil {
				return nil, fmt.Errorf("%s: %w", w.path, jerr)
			}
		}
	} else {
		w.vapid, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	pub, err := w.vapid.PublicKey.ECDH()
	if err != nil {
		return nil, err
	}
	w.public = b64url.EncodeToString(pub.Bytes())
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: globalOnly}
	w.client = &http.Client{
		Timeout:       pushTimeout,
		Transport:     &http.Transport{DialContext: dialer.DialContext, Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return w, nil
}

func loadOrMakeKey(path string) (*ecdsa.PrivateKey, error) {
	if data, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("%s: not PEM", path)
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func (w *WebPush) saveLocked() {
	if w.path == "" {
		return
	}
	data, _ := json.MarshalIndent(w.subs, "", "  ")
	if err := os.WriteFile(w.path+".tmp", data, 0o600); err == nil {
		_ = os.Rename(w.path+".tmp", w.path)
	} else {
		log.Printf("webpush: write %s: %v", w.path, err)
	}
}

func (w *WebPush) subscriptions(account string) []pushSubscription {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]pushSubscription(nil), w.subs[strings.ToLower(account)]...)
}

func (w *WebPush) drop(account, endpoint string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	key := strings.ToLower(account)
	kept := w.subs[key][:0]
	for _, sub := range w.subs[key] {
		if sub.Endpoint != endpoint {
			kept = append(kept, sub)
		}
	}
	w.subs[key] = kept
	w.saveLocked()
}

// handleWEBPUSH is WEBPUSH REGISTER <endpoint> <keys> | UNREGISTER <endpoint>.
func (s *Server) handleWEBPUSH(c *Client, msg *Message) {
	w := s.webpush
	if w == nil || !c.hasCap("soju.im/webpush") {
		c.SendNumeric(ERR_UNKNOWNCOMMAND, "WEBPUSH :Unknown command")
		return
	}
	if len(msg.Params) < 2 {
		c.sendFail("WEBPUSH", "INVALID_PARAMS", "Insufficient parameters")
		return
	}
	sub, endpoint := strings.ToUpper(msg.Params[0]), msg.Params[1]
	account := c.Account()
	if account == "" {
		c.sendFail("WEBPUSH", "INVALID_PARAMS", "Log in to receive push notifications", sub)
		return
	}
	switch sub {
	case "REGISTER":
		if len(msg.Params) < 3 {
			c.sendFail("WEBPUSH", "INVALID_PARAMS", "Insufficient parameters", sub)
			return
		}
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.Host == "" || len(endpoint) > 300 {
			c.sendFail("WEBPUSH", "INVALID_PARAMS", "The endpoint must be an https URL", sub)
			return
		}
		keys := map[string]string{}
		for _, kv := range strings.Split(msg.Params[2], ";") {
			if k, v, ok := strings.Cut(kv, "="); ok {
				keys[k] = unescapeTagValue(v)
			}
		}
		p256, err1 := decodeB64URL(keys["p256dh"])
		auth, err2 := decodeB64URL(keys["auth"])
		_, err3 := ecdh.P256().NewPublicKey(p256)
		if err1 != nil || err2 != nil || err3 != nil || len(auth) != 16 {
			c.sendFail("WEBPUSH", "INVALID_PARAMS", "The keys must hold a P-256 p256dh and a 16-octet auth", sub)
			return
		}
		entry := pushSubscription{Endpoint: endpoint, P256dh: keys["p256dh"], Auth: keys["auth"],
			Tags: c.hasCap("message-tags") && c.hasCap("server-time")}
		w.mu.Lock()
		key := strings.ToLower(account)
		list := w.subs[key][:0]
		for _, old := range w.subs[key] {
			if old.Endpoint != endpoint {
				list = append(list, old)
			}
		}
		if len(list) >= pushMaxPerAccount {
			w.mu.Unlock()
			c.sendFail("WEBPUSH", "INVALID_PARAMS", "Too many push subscriptions", sub)
			return
		}
		w.subs[key] = append(list, entry)
		w.saveLocked()
		w.mu.Unlock()
		c.Send(fmt.Sprintf(":%s WEBPUSH REGISTER %s", s.name, endpoint))
	case "UNREGISTER":
		w.drop(account, endpoint)
		c.Send(fmt.Sprintf(":%s WEBPUSH UNREGISTER %s", s.name, endpoint))
	default:
		c.sendFail("WEBPUSH", "INVALID_PARAMS", "Unknown subcommand", sub)
	}
}

// pushTo sends line (without tags) to every subscription of account; tags
// carries msgid and time for subscriptions that asked for tags.
func (w *WebPush) pushTo(account, line string, tags map[string]string, urgency string) {
	if w == nil || account == "" {
		return
	}
	for _, sub := range w.subscriptions(account) {
		wire := line
		if sub.Tags && len(tags) > 0 {
			wire = FormatTags(tags) + line
		}
		go w.push(account, sub, wire, urgency)
	}
}

func (w *WebPush) push(account string, sub pushSubscription, line, urgency string) {
	p256, err1 := decodeB64URL(sub.P256dh)
	auth, err2 := decodeB64URL(sub.Auth)
	if err1 != nil || err2 != nil {
		return
	}
	as, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return
	}
	body, err := pushEncrypt([]byte(line), p256, auth, as, salt, pushPadTo)
	if err != nil {
		log.Printf("webpush: encrypt: %v", err)
		return
	}
	u, err := url.Parse(sub.Endpoint)
	if err != nil {
		return
	}
	authz, err := vapidAuthorization(w.vapid, u.Scheme+"://"+u.Host, w.subject, time.Now().Add(vapidLifetime))
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), pushTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("TTL", fmt.Sprint(pushTTL))
	req.Header.Set("Urgency", urgency)
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", authz)
	resp, err := w.client.Do(req)
	if err != nil {
		log.Printf("webpush: %s: %v", u.Host, err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		w.drop(account, sub.Endpoint) // RFC 8030 7.3: the subscription is gone
	} else if resp.StatusCode/100 != 2 {
		log.Printf("webpush: %s refused a push: %d", u.Host, resp.StatusCode)
	}
}

// mentions reports whether text names nick as a whole word, ASCII case folded.
func mentions(text, nick string) bool {
	t, n := strings.ToLower(text), strings.ToLower(nick)
	word := func(b byte) bool {
		return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b == '-' || b == '[' || b == ']' || b == '\\' || b == '`' || b == '^' || b == '{' || b == '}' || b == '|'
	}
	for i := 0; ; {
		j := strings.Index(t[i:], n)
		if j < 0 {
			return false
		}
		at := i + j
		before := at == 0 || !word(t[at-1])
		after := at+len(n) == len(t) || !word(t[at+len(n)])
		if before && after {
			return true
		}
		i = at + 1
	}
}

// pushText cuts a message's text to what a push carries.
func pushText(text string) string {
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		text = text[:i]
	}
	return truncateUTF8(text, pushMaxText)
}
