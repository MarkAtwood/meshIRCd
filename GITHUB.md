# GitHub Identity Integration

GitHub-based authentication and identity verification for MeshIRCd. Three mechanisms for different use cases: pre-existing tokens, device flow, and post-connect verification.

## Overview

| Mechanism | When | DID Format | Result |
|-----------|------|------------|--------|
| SASL OAUTHBEARER | At connect time | `did:github:<username>` | Authenticated + account set |
| SASL GITHUB | At connect time | `did:github:<username>` | Authenticated + account set |
| IDENTITY CHALLENGE github | Post-connect | `did:github:<username>` | Additional verified identity |

All three mechanisms validate the user against GitHub's API and produce the same DID format. The difference is timing and how the token is obtained:

- **SASL OAUTHBEARER** — Client already has a GitHub OAuth token (PAT, gh CLI token, etc.)
- **SASL GITHUB** — Client initiates device flow; user authorizes in browser
- **IDENTITY CHALLENGE github** — Already connected; add GitHub verification as additional identity

## Prerequisites

### GitHub OAuth App Setup

1. Go to GitHub Settings > Developer Settings > OAuth Apps > New OAuth App
2. Fill in:
   - **Application name**: e.g., "MyNetwork IRC"
   - **Homepage URL**: Your network's website
   - **Authorization callback URL**: Not used for device flow; use homepage URL
3. After creation, note the **Client ID**
4. Generate a **Client Secret** (required for device flow)

> Device flow requires both client ID and client secret. The client secret is sent server-side only, never to IRC clients.

### Required Scopes

The server requests only `read:user` scope, which allows:
- Reading the user's GitHub username and ID
- No write access to repositories or other data

## Configuration

Configuration is loaded with this priority: **flags > environment variables > config file**

### Command-Line Flags

```bash
meshircd \
  -github-client-id "Iv1.xxxxxxxxxxxxxxxx" \
  -github-client-secret "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
```

### Environment Variables

```bash
export GITHUB_CLIENT_ID="Iv1.xxxxxxxxxxxxxxxx"
export GITHUB_CLIENT_SECRET="xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
meshircd
```

### Config File

Create `<data-dir>/github-oauth.json`:

```json
{
  "client_id": "Iv1.xxxxxxxxxxxxxxxx",
  "client_secret": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
}
```

The data directory is set via `-data` flag.

### Verifying Configuration

On startup, if GitHub OAuth is configured:
```
GitHub OAuth configured (client_id: Iv1.xxxx...), SASL GITHUB enabled
```

Check available SASL mechanisms:
```
CAP LS 302
```
Response includes `sasl` capability. After `CAP REQ :sasl`, send `AUTHENTICATE *` to abort and receive mechanism list:
```
908 * EXTERNAL,OAUTHBEARER,PLAIN,GITHUB :are available SASL mechanisms
```

`GITHUB` appears only when OAuth is configured.

## SASL OAUTHBEARER

For clients that already have a GitHub access token. Follows [RFC 7628](https://datatracker.ietf.org/doc/html/rfc7628).

### Token Sources

Valid GitHub OAuth tokens can be obtained from:
- Personal Access Tokens (classic or fine-grained)
- GitHub CLI (`gh auth token`)
- OAuth apps with `read:user` scope
- GitHub Apps with user installation

### Protocol Flow

```
Client: CAP REQ :sasl
Server: CAP * ACK :sasl
Client: AUTHENTICATE OAUTHBEARER
Server: AUTHENTICATE +
Client: AUTHENTICATE <base64-encoded-oauthbearer>
Server: 900 * alice!~alice@host alice :You are now logged in as alice
Server: 903 * :SASL authentication successful
```

### OAUTHBEARER Format

RFC 7628 format: `n,,\x01auth=Bearer <token>\x01\x01`

Encoded as base64:

```
n,,^Aauth=Bearer gho_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx^A^A
```

Where `^A` is ASCII 0x01.

### Example: Building the Auth String

Python:
```python
import base64
token = "gho_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
auth = f"n,,\x01auth=Bearer {token}\x01\x01"
encoded = base64.b64encode(auth.encode()).decode()
print(encoded)
```

Shell (with `gh` CLI):
```bash
TOKEN=$(gh auth token)
printf 'n,,\x01auth=Bearer %s\x01\x01' "$TOKEN" | base64
```

### Example: Irssi

```irssi
/network add -sasl_mechanism OAUTHBEARER -sasl_password "gho_xxx..." GitHub
/server add -network GitHub irc.example.com 6697 -ssl
```

### Example: WeeChat

```weechat
/set irc.server.github.sasl_mechanism oauthbearer
/set irc.server.github.sasl_password "gho_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
```

### Error Cases

| Error | Meaning |
|-------|---------|
| 904 `:SASL OAUTHBEARER: invalid format` | Malformed OAUTHBEARER payload |
| 904 `:SASL OAUTHBEARER: token validation failed` | Token rejected by GitHub API |

## SASL GITHUB

Device flow authentication for clients without a pre-existing token. The server initiates OAuth device flow; user authorizes in browser.

### Protocol Flow

```
Client: CAP REQ :sasl
Server: CAP * ACK :sasl
Client: AUTHENTICATE GITHUB
Server: AUTHENTICATE <base64("https://github.com/login/device ABCD-1234")>
```

At this point:
1. Client displays the URL and code to user
2. User opens URL in browser, enters code, authorizes
3. Server polls GitHub in background (5-10 second intervals)

On success:
```
Server: 900 * alice!~alice@host alice :You are now logged in as alice
Server: 903 * :SASL authentication successful
```

On timeout (code expires after ~15 minutes):
```
Server: 904 * :SASL GITHUB authentication timed out
```

On user denial:
```
Server: 904 * :SASL GITHUB authentication denied
```

### Client Implementation

1. Decode the AUTHENTICATE response from base64
2. Split on space: `<verification_url> <user_code>`
3. Display to user: "Go to {url} and enter code: {code}"
4. Wait for server response (900/903 or 904)

The client does NOT poll or do further AUTHENTICATE exchanges. The server handles polling automatically.

### Aborting

To cancel in-progress device flow:
```
AUTHENTICATE *
```
Server responds:
```
906 * :SASL authentication aborted
```

### Example: Client Display

```
[Server] To authenticate with GitHub:
         1. Go to https://github.com/login/device
         2. Enter code: ABCD-1234
         Waiting for authorization...
```

### Rate Limiting

GitHub rate limits device flow requests. On rate limit:
```
904 * :SASL GITHUB failed: rate_limited: retry after 60s
```

The server respects `Retry-After` headers and exponential backoff.

## did:github Identity

Post-connect GitHub verification adds `did:github:<username>` as an additional verified identity without re-authenticating the IRC session.

### Protocol Flow

```
Client: IDENTITY CHALLENGE github
Server: NOTICE alice :To verify GitHub identity, go to https://github.com/login/device and enter: WXYZ-5678
```

User completes authorization in browser. On success:
```
Server: NOTICE alice :Identity verified: did:github:alicedev
```

On expiry:
```
Server: NOTICE alice :GitHub verification expired. Use IDENTITY CHALLENGE github to try again.
```

On denial:
```
Server: NOTICE alice :GitHub verification denied. Use IDENTITY CHALLENGE github to try again.
```

### Error Cases

| Response | Meaning |
|----------|---------|
| `FAIL IDENTITY NOT_CONFIGURED github` | GitHub OAuth not configured on server |
| `FAIL IDENTITY RATE_LIMITED github` | GitHub API rate limited |
| `FAIL IDENTITY FAILED github` | Device flow initiation failed |

### Checking Pending Verification

If a verification is already in progress:
```
IDENTITY CHALLENGE github
```
Server responds:
```
NOTICE alice :GitHub verification already in progress. Go to https://github.com/login/device and enter: WXYZ-5678
```

### WHOIS Output

After GitHub identity verification:
```
/whois alice
```
```
:server 311 you alice ~alice host.example * :Alice Smith
:server 320 you alice :DID did:github:alicedev
:server 312 you alice irc.example.com :Example Network
:server 318 you alice :End of WHOIS list
```

If the user has both a primary DID (from SASL EXTERNAL) and GitHub identity:
```
:server 320 you alice :DID did:key:z6Mk...
:server 320 you alice :Verified true
:server 320 you alice :DID did:github:alicedev
```

### Difference from SASL Mechanisms

| Aspect | SASL GITHUB | IDENTITY CHALLENGE github |
|--------|-------------|---------------------------|
| When | Before registration | After connected |
| Sets account | Yes | No |
| Sets primary DID | Yes | No (additional identity) |
| Can combine with SASL EXTERNAL | No | Yes |

Use IDENTITY CHALLENGE github when:
- Already authenticated via SASL EXTERNAL (TLS client cert)
- Want to add GitHub as additional verified identity
- Don't want GitHub to be the primary account

## Federation

GitHub identities propagate across the mesh via S2S protocol.

### User Object in S2S

```json
{
  "@type": "User",
  "@id": "urn:irc:user:irc.example.com:alice",
  "nick": "alice",
  "ident": "alice",
  "host": "example.com",
  "realname": "Alice Smith",
  "identity": {
    "@context": ["https://www.w3.org/ns/did/v1"],
    "id": "did:key:z6Mk...",
    "proof": {...}
  },
  "identities": [
    {"type": "did:github", "id": "did:github:alicedev"}
  ]
}
```

### Identity Update Event

When GitHub identity is verified, the server broadcasts:

```json
{
  "@context": "https://ns.ircd.example/s2s/v1",
  "@type": "IdentityUpdate",
  "@id": "urn:irc:event:irc.example.com:12400",
  "seq": 12400,
  "origin": "urn:irc:server:irc.example.com",
  "ts": "2026-08-07T12:00:00Z",
  "user": "urn:irc:user:irc.example.com:alice",
  "identities": [
    {"type": "did:github", "id": "did:github:alicedev"}
  ],
  "sig": "...",
  "sigAlg": "ed25519"
}
```

### Trust Model

Remote servers trust identity claims from the originating server. The originating server:
1. Performed the OAuth flow
2. Validated the token against GitHub's API
3. Signed the S2S event with its federation key

Re-verification against GitHub is not performed by receiving servers.

## Client Compatibility

### Full Support

Clients with SASL OAUTHBEARER or SASL GITHUB support:
- Automatic device flow UI
- Token management

### Partial Support (OAUTHBEARER only)

Most modern IRC clients support SASL OAUTHBEARER:
- Irssi (with sasl script)
- WeeChat
- HexChat (via SASL plugin)
- Textual
- The Lounge

Configure with mechanism `OAUTHBEARER` and your GitHub token as password.

### Basic Support (IDENTITY CHALLENGE)

Any client can use post-connect verification:
```
/quote IDENTITY CHALLENGE github
```
Then watch for NOTICE with verification URL and code.

### No Special Support Needed

For servers without GitHub OAuth configured, SASL EXTERNAL and PLAIN continue to work normally. GitHub features simply don't appear in capability negotiation.

## Security Considerations

1. **Client secret protection** — Never send client secret to IRC clients; it's used server-side only for device flow polling

2. **Token scope** — Only `read:user` is requested; the server cannot access repositories or modify anything

3. **Token lifetime** — GitHub tokens may expire; SASL GITHUB obtains fresh tokens each time

4. **Rate limiting** — Respect GitHub's rate limits; the server implements exponential backoff

5. **DID format** — `did:github:<username>` is a synthetic DID; GitHub doesn't issue DIDs natively, but the format provides consistent identity representation

6. **Username changes** — GitHub usernames can change; DID remains based on username at verification time. Re-verify to update.

7. **Account linking** — GitHub identity is an assertion. For bidirectional proof, the GitHub profile could contain the IRC DID in the bio (not currently verified).

## Quick Reference

### Operator Setup
```bash
# Register OAuth app at https://github.com/settings/developers
# Set environment:
export GITHUB_CLIENT_ID="Iv1.xxxx"
export GITHUB_CLIENT_SECRET="xxxx"
meshircd -data /var/lib/meshircd
```

### User: Existing Token
```
CAP REQ :sasl
AUTHENTICATE OAUTHBEARER
AUTHENTICATE <base64(n,,\x01auth=Bearer <token>\x01\x01)>
```

### User: Device Flow
```
CAP REQ :sasl
AUTHENTICATE GITHUB
# Server sends URL and code
# Authorize in browser
# Server sends 903 on success
```

### User: Post-Connect
```
IDENTITY CHALLENGE github
# Server sends NOTICE with URL and code
# Authorize in browser
# Server sends NOTICE on success
```

### Checking Identity
```
/whois <nick>
# Look for: :server 320 <nick> :DID did:github:<username>
```
