# IRC Identity Extension

Self-sovereign identity for IRC. A user proves control of a DID by signing a
server challenge, and the DID is attached to their presence: in WHOIS, in the
IRCv3 `identity` metadata key, in a `did` message tag, and across federation.

## Overview

- What a user claims is a **DID URI**, nothing more: `did:key:z6Mk…` or
  `did:web:example.org`. It fits in one IRC line.
- The server finds the key itself: a `did:key` *is* the key, and a `did:web`
  is resolved to its DID document over HTTPS.
- Two commands: `IDENTITY CHALLENGE` for a nonce and `IDENTITY PROVE` to answer
  it, plus `IDENTITY CLEAR`.
- Any further claims about the user (other accounts, a homepage, credentials)
  belong in the DID's own document, published by whoever controls the DID, not
  asserted by the client at login.

## Capabilities

```
CAP REQ :identity draft/metadata-2 batch
```

- `identity` — this extension: the `IDENTITY` command and the `did` message tag
  on messages from verified users
- `draft/metadata-2` (optional) — read the `identity` key with `METADATA` and be
  notified when it changes (subscribe with `METADATA * SUB identity`)

## C2S Protocol

### Request a challenge

```
C: IDENTITY CHALLENGE
S: :server IDENTITY CHALLENGE :irc:alice@irc.example.com:1722870000
```

The challenge is `irc:<nick>@<server>:<unix-time>`. It is good for one
`IDENTITY PROVE` attempt, for five minutes, and only for the nick and server it
names. A client may ask for one every ten seconds.

The reply is an `IDENTITY` server message rather than a numeric: 761 is
metadata-2's `RPL_KEYVALUE` and 903 is `RPL_SASLSUCCESS`.

### Prove a DID

```
C: IDENTITY PROVE <did> <signature>
S: :server IDENTITY VERIFIED <did>
```

`<signature>` is an Ed25519 signature over the challenge string's octets,
exactly as the server sent it, encoded as multibase base58btc (`z…`) or as
base64.

| DID method | Where the key comes from |
|------------|--------------------------|
| `did:key` | the DID itself (an Ed25519 multikey); nothing is fetched |
| `did:web` | the document at `https://<domain>/.well-known/did.json` (or `/<path>/did.json`); any Ed25519 key it lists may sign |

Errors:

```
FAIL IDENTITY NO_CHALLENGE PROVE :Ask for an IDENTITY CHALLENGE first
FAIL IDENTITY INVALID_SIGNATURE PROVE :The signature does not verify with the DID's key
FAIL IDENTITY UNRESOLVABLE PROVE :The DID could not be resolved: <why>
FAIL IDENTITY INVALID_PARAMS PROVE :That is not a DID
```

### Clear it

```
C: IDENTITY CLEAR
S: :server IDENTITY CLEARED
```

`METADATA * SET identity` (no value) and `METADATA * CLEAR` clear it too.
`METADATA * SET identity :<value>` is refused with `KEY_NO_PERMISSION`: only a
proof sets it.

## Reading an identity

### WHOIS

```
:server 311 alice bob ~bob host.example.com * :Bob Smith
:server 320 alice bob :DID did:key:z6MkhaXgBZDvotDUSSc9MQVg39RKGHVx9zjSFMTTxJfNsJT4
:server 320 alice bob :Verified true
:server 318 alice bob :End of /WHOIS list
```

`Verified true` means this server checked the proof. A user on a federation
peer shows `Verified false`: their home server checked it, and this one took
the peer's word.

### METADATA

```
C: METADATA bob GET identity
S: :server 761 alice bob identity * :did:key:z6MkhaXgBZDvotDUSSc9MQVg39RKGHVx9zjSFMTTxJfNsJT4
```

Subscribers to `identity` who share a channel with, or monitor, the user get
`METADATA <nick> identity * :<did>` when it is proved, and an empty value when
it is cleared.

### Message tag

Messages from a verified user carry `did=<did>` to clients with `identity`.

## S2S Protocol

The home server sends `IdentityUpdate` when a user's DID is proved or cleared,
and includes it in `UserOnline` and in sync:

```json
{
  "@type": "IdentityUpdate",
  "user": "urn:irc:user:irc.example.com:bob",
  "identity": "did:key:z6MkhaXgBZDvotDUSSc9MQVg39RKGHVx9zjSFMTTxJfNsJT4"
}
```

`identity` is the DID string, or `null` when cleared. A receiver also accepts an
identity *document* from an older server and takes its `id` as the DID.
Updates are accepted only from the user's home server.

## Client Implementation Guide

Any client can do it with raw commands:

```
/quote IDENTITY CHALLENGE
  (sign the challenge text with your DID's Ed25519 key)
/quote IDENTITY PROVE did:key:z6Mk... z3sK9...
```

A client that supports the extension does the same with a stored key: on
connect, ask for a challenge, sign it, prove, and show other users' `DID` and
`Verified` lines.

## Security Considerations

1. **Freshness and binding** — A challenge names the nick and server and
   expires in five minutes, so a signature cannot be replayed elsewhere or later.
2. **One attempt** — A challenge is consumed by the first `PROVE`, right or
   wrong, so signatures cannot be guessed against it.
3. **did:web resolution** — The server fetches over HTTPS only, refuses private
   and loopback addresses, and bounds the document's size.
4. **Claims** — The server vouches only that the user holds the DID's key. What
   the DID's document says about its controller is theirs to answer for.
5. **Privacy** — A DID is public to the network once proved.
6. **Key compromise** — Clear the identity and prove a new DID.
