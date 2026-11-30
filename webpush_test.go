package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := decodeB64URL(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 8291 Section 5 and Appendix A, byte for byte.
func TestPushEncryptRFC8291Vector(t *testing.T) {
	asPriv, err := ecdh.P256().NewPrivateKey(mustB64(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := pushEncrypt(
		[]byte("When I grow up, I want to be a watermelon"),
		mustB64(t, "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcx aOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
		mustB64(t, "BTBZMqHH6r4Tts7J_aSIgg"),
		asPriv,
		mustB64(t, "DGv6ra1nlYgDCS1FRnbzlw"),
		0, // the example does not pad
	)
	if err != nil {
		t.Fatal(err)
	}
	want := "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml" +
		"mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT" +
		"pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
	if b64url.EncodeToString(got) != want {
		t.Fatalf("body\n got %s\nwant %s", b64url.EncodeToString(got), want)
	}
}

func TestVAPIDSignatureVerifies(t *testing.T) {
	w, err := newWebPush(testServer(t), "")
	if err != nil {
		t.Fatal(err)
	}
	h, err := vapidAuthorization(w.vapid, "https://push.example", "https://irc.test/", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.TrimPrefix(strings.SplitN(h, ",", 2)[0], "vapid t=")
	parts := strings.Split(tok, ".")
	sig := mustB64(t, parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(&w.vapid.PublicKey, digest[:], r, s) {
		t.Fatal("VAPID signature does not verify")
	}
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if !strings.Contains(string(claims), `"aud":"https://push.example"`) || !strings.Contains(h, "k="+w.public) {
		t.Errorf("claims %s header %s", claims, h)
	}
}

func TestGlobalOnly(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "10.1.2.3:443", "192.168.0.1:443", "169.254.1.1:443", "[::1]:443", "100.100.1.1:443", "[fd00::1]:443"} {
		if globalOnly("tcp", addr, nil) == nil {
			t.Errorf("%s allowed", addr)
		}
	}
	if err := globalOnly("tcp", "93.184.216.34:443", nil); err != nil {
		t.Errorf("public address refused: %v", err)
	}
}

func TestWEBPUSHRegisterAndPush(t *testing.T) {
	s := testServer(t)
	w, err := newWebPush(s, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.webpush = w

	var mu sync.Mutex
	var got []*http.Request
	var bodies [][]byte
	ps := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, bodies = append(got, r), append(bodies, b)
		mu.Unlock()
		rw.WriteHeader(http.StatusCreated)
	}))
	defer ps.Close()
	w.client = ps.Client() // the test push service is on loopback

	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	keys := "p256dh=" + b64url.EncodeToString(ua.PublicKey().Bytes()) + ";auth=" + b64url.EncodeToString([]byte("0123456789abcdef"))

	addAccount(s, "alice", "a long password")
	a := register(t, s, "alice", "sasl", "soju.im/webpush", "message-tags", "server-time")
	if got := a.run("WEBPUSH REGISTER " + ps.URL + "/sub " + keys); !containsLine(got, "INVALID_PARAMS") {
		t.Errorf("unauthenticated REGISTER: %v", got)
	}
	login(t, a, "alice", "a long password")
	if got := a.run("WEBPUSH REGISTER http://push.example/x " + keys); !containsLine(got, "must be an https URL") {
		t.Errorf("http endpoint: %v", got)
	}
	if got := a.run("WEBPUSH REGISTER " + ps.URL + "/sub " + keys); !containsLine(got, "WEBPUSH REGISTER "+ps.URL+"/sub") {
		t.Fatalf("REGISTER: %v", got)
	}

	b := register(t, s, "bob")
	b.run("PRIVMSG alice :wake up")
	b.join("#p")
	a.join("#p")
	b.run("PRIVMSG #p :not for her")
	b.run("PRIVMSG #p :alice, look")

	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("want 2 pushes (the DM and the mention), got %d", len(got))
	}
	for i, r := range got {
		if r.Header.Get("Content-Encoding") != "aes128gcm" || !strings.HasPrefix(r.Header.Get("Authorization"), "vapid t=") || r.Header.Get("TTL") == "" {
			t.Errorf("push %d headers: %v", i, r.Header)
		}
		if len(bodies[i]) != 86+pushPadTo+16 {
			t.Errorf("push %d is %d octets; every push must be the same size", i, len(bodies[i]))
		}
	}
	if ls := a.capLS(); !strings.Contains(ls, " soju.im/webpush ") {
		t.Errorf("LS: %s", ls)
	}
	if got := a.run("WEBPUSH UNREGISTER " + ps.URL + "/sub"); !containsLine(got, "WEBPUSH UNREGISTER") {
		t.Errorf("UNREGISTER: %v", got)
	}
	if len(w.subscriptions("alice")) != 0 {
		t.Error("subscription not dropped")
	}
}
