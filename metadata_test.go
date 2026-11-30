package main

import (
	"strings"
	"testing"
)

var metaCaps = []string{"draft/metadata-2", "batch"}

func TestMetadataCapValueAndGate(t *testing.T) {
	s := testServer(t)
	c := connect(t, s)
	c.send("CAP LS 302")
	if ls := c.expect(" LS "); !strings.Contains(ls, "draft/metadata-2=max-subs=50,max-keys=20,max-value-bytes=300") {
		t.Errorf("LS: %q", ls)
	}
	plain := register(t, s, "plain")
	if got := plain.run("METADATA * LIST"); !containsLine(got, " 421 ") {
		t.Errorf("METADATA without the cap: %v", got)
	}
}

func TestMetadataSetGetListClear(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", metaCaps...)
	b := register(t, s, "bob", metaCaps...)

	if got := a.run("METADATA * SET display-name :Alice L"); !containsLine(got, " 761 alice alice display-name * :Alice L") {
		t.Errorf("SET: %v", got)
	}
	got := b.run("METADATA alice GET display-name url BAD!KEY")
	for _, want := range []string{"BATCH +", " 761 bob alice display-name * :Alice L", " 766 bob alice url :key not set", "FAIL METADATA KEY_INVALID bad!key", "BATCH -"} {
		if !containsLine(got, want) {
			t.Errorf("GET lacks %q: %v", want, got)
		}
	}
	if got := b.run("METADATA alice SET url :x"); !containsLine(got, "FAIL METADATA KEY_NO_PERMISSION alice url") {
		t.Errorf("SET on another user: %v", got)
	}
	if got := a.run("METADATA * SET url"); !containsLine(got, "FAIL METADATA KEY_NOT_SET alice url") {
		t.Errorf("delete unset: %v", got)
	}
	if got := a.run("METADATA * SET url :" + strings.Repeat("u", maxMetaValueBytes+1)); !containsLine(got, "FAIL METADATA VALUE_INVALID") {
		t.Errorf("long value: %v", got)
	}
	if got := b.run("METADATA alice LIST"); !containsLine(got, "display-name * :Alice L") {
		t.Errorf("LIST: %v", got)
	}
	if got := b.run("WHOIS alice"); !containsLine(got, " 760 bob alice display-name * :Alice L") {
		t.Errorf("WHOIS 760: %v", got)
	}
	if got := a.run("METADATA * CLEAR"); !containsLine(got, " 766 alice alice display-name") {
		t.Errorf("CLEAR: %v", got)
	}
	if got := b.run("METADATA alice LIST"); containsLine(got, " 761 ") {
		t.Errorf("after CLEAR: %v", got)
	}
	if got := b.run("METADATA nobody LIST"); !containsLine(got, "FAIL METADATA INVALID_TARGET nobody") {
		t.Errorf("bad target: %v", got)
	}
	if got := b.run("METADATA * FROB"); !containsLine(got, "FAIL METADATA SUBCOMMAND_INVALID FROB") {
		t.Errorf("bad sub: %v", got)
	}
}

func TestMetadataSubscriptionsAndNotify(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", metaCaps...)
	sub := register(t, s, "bob", metaCaps...)
	unsub := register(t, s, "carol", metaCaps...)
	twoSharedChannels(t, a, sub)
	unsub.join("#one")
	a.sync()
	sub.sync()

	if got := sub.run("METADATA * SUB display-name avatar NOPE!"); !containsLine(got, " 770 bob display-name avatar") || !containsLine(got, "KEY_INVALID") {
		t.Errorf("SUB: %v", got)
	}
	if got := sub.run("METADATA * SUBS"); !containsLine(got, " 772 bob avatar display-name") || !containsLine(got, "metadata-subs") {
		t.Errorf("SUBS: %v", got)
	}

	a.run("METADATA * SET display-name :Alice")
	sub.expect(":irc.test METADATA alice display-name * :Alice")
	if got := sub.sync(); count(got, "METADATA alice") != 0 {
		t.Errorf("bob notified twice: %v", got)
	}
	if got := unsub.sync(); containsLine(got, "METADATA alice") {
		t.Errorf("carol is not subscribed but was notified: %v", got)
	}

	// Channel keys: ops only, members notified.
	if got := sub.run("METADATA #one SET url :https://x"); !containsLine(got, "KEY_NO_PERMISSION #one url") {
		t.Errorf("non-op channel SET: %v", got)
	}
	sub.run("METADATA * SUB url")
	a.run("METADATA #one SET url :https://x")
	sub.expect("METADATA #one url * :https://x")

	// A newcomer subscribed to display-name learns it on JOIN.
	late := register(t, s, "dave", metaCaps...)
	late.run("METADATA * SUB display-name url")
	late.send("JOIN #one")
	got := late.until(" 366 dave #one ")
	got = append(got, late.sync()...)
	if !containsLine(got, "METADATA #one url * :https://x") || !containsLine(got, "METADATA alice display-name * :Alice") {
		t.Errorf("JOIN sync: %v", got)
	}

	if got := sub.run("METADATA * UNSUB display-name"); !containsLine(got, " 771 bob display-name") {
		t.Errorf("UNSUB: %v", got)
	}
	a.run("METADATA * SET display-name :Alicia")
	if got := sub.sync(); containsLine(got, "Alicia") {
		t.Errorf("notified after UNSUB: %v", got)
	}
}

func TestMetadataSubLimit(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", metaCaps...)
	keys := make([]string, maxMetaSubs+2)
	for i := range keys {
		keys[i] = "k" + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	got := a.run("METADATA * SUB " + strings.Join(keys, " "))
	if !containsLine(got, "FAIL METADATA TOO_MANY_SUBS "+keys[maxMetaSubs]) {
		t.Errorf("limit: %v", got)
	}
}

func TestIdentityChallengeIsNotANumeric(t *testing.T) {
	s := testServer(t)
	a := register(t, s, "alice", "identity")
	if got := a.run("IDENTITY CHALLENGE"); !containsLine(got, ":irc.test IDENTITY CHALLENGE :irc:alice@") {
		t.Errorf("got %v", got)
	}
}
