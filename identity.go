package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Identity constants
const (
	IdentityContextURL = "https://ns.ircd.example/identity/v1"
	DIDContextURL      = "https://www.w3.org/ns/did/v1"

	// Proof types
	ProofTypeEd25519Sig2020 = "Ed25519Signature2020"

	// Challenge validity
	ChallengeValidity = 5 * time.Minute

	// DID method constants
	DIDMethodKey = "key"
	DIDMethodWeb = "web"

	// DID web fetch limits
	DIDWebFetchTimeout = 10 * time.Second
	DIDWebMaxSize      = 64 * 1024 // 64KB max for DID documents
)

// Multibase prefix for Ed25519 public keys (z = base58btc)
const MultibaseEd25519Prefix = "z"

// JSON parsing limits to prevent stack exhaustion from deeply nested documents
const maxJSONDepth = 32

// ErrJSONTooDeep indicates JSON nesting exceeded the allowed depth limit.
var ErrJSONTooDeep = errors.New("JSON nesting too deep")

// validateJSONDepth scans JSON bytes and rejects if bracket nesting exceeds maxDepth.
// This prevents stack exhaustion attacks via deeply nested objects/arrays.
func validateJSONDepth(data []byte, maxDepth int) error {
	depth := 0
	inString := false
	escape := false
	for _, b := range data {
		if escape {
			escape = false
			continue
		}
		if b == '\\' && inString {
			escape = true
			continue
		}
		if b == '"' {
			inString = !inString
			continue
		}
		if inString {
			continue
		}
		switch b {
		case '{', '[':
			depth++
			if depth > maxDepth {
				return ErrJSONTooDeep
			}
		case '}', ']':
			if depth == 0 {
				return errors.New("unbalanced JSON brackets")
			}
			depth--
		}
	}
	// Reject unclosed brackets (e.g., "[[[" without matching "]]]")
	if depth != 0 {
		return errors.New("unclosed JSON brackets")
	}
	return nil
}

// IdentityDocument represents a user's self-sovereign identity following the W3C DID specification.
// It contains the DID, public keys, service endpoints, and optionally a cryptographic proof.
type IdentityDocument struct {
	Context     interface{}          `json:"@context"`
	ID          string               `json:"id"` // DID
	AlsoKnownAs []string             `json:"alsoKnownAs,omitempty"`
	PublicKey   []PublicKeyEntry     `json:"publicKey,omitempty"`
	Service     []ServiceEndpoint    `json:"service,omitempty"`
	Credentials []json.RawMessage    `json:"verifiableCredential,omitempty"`
	Proof       *Proof               `json:"proof,omitempty"`
}

// PublicKeyEntry represents a public key in a DID document per W3C DID specification.
// The key is encoded in multibase format (base58btc with 'z' prefix).
type PublicKeyEntry struct {
	ID                 string `json:"id"`
	Type               string `json:"type"`
	Controller         string `json:"controller"`
	PublicKeyMultibase string `json:"publicKeyMultibase,omitempty"`
}

// ServiceEndpoint represents a service endpoint in a DID document.
// Services allow the DID subject to advertise ways to communicate or interact.
type ServiceEndpoint struct {
	ID              string `json:"id"`
	Type            string `json:"type"`
	ServiceEndpoint string `json:"serviceEndpoint"`
}

// Proof represents a cryptographic proof on an identity document per W3C Data Integrity spec.
// Contains the signature, creation time, verification method reference, and challenge.
type Proof struct {
	Type               string `json:"type"`
	Created            string `json:"created"`
	VerificationMethod string `json:"verificationMethod"`
	Challenge          string `json:"challenge"`
	ProofPurpose       string `json:"proofPurpose"`
	ProofValue         string `json:"proofValue"`
}

// DID represents a parsed Decentralized Identifier
type DID struct {
	Method     string // e.g., "key", "web"
	Identifier string // method-specific identifier
	Fragment   string // optional fragment (e.g., "#key-1")
	Base       string // DID without fragment (did:method:identifier)
}

// ParseDID parses a DID string into components
func ParseDID(did string) (*DID, error) {
	if !strings.HasPrefix(did, "did:") {
		return nil, errors.New("invalid DID: must start with 'did:'")
	}

	// Split off fragment
	fragment := ""
	if idx := strings.Index(did, "#"); idx != -1 {
		fragment = did[idx+1:]
		did = did[:idx]
	}

	parts := strings.SplitN(did, ":", 3)
	if len(parts) < 3 {
		return nil, errors.New("invalid DID: must have format 'did:method:identifier'")
	}

	return &DID{
		Method:     parts[1],
		Identifier: parts[2],
		Fragment:   fragment,
		Base:       did,
	}, nil
}

// String returns the full DID string including fragment
func (d *DID) String() string {
	if d.Fragment != "" {
		return d.Base + "#" + d.Fragment
	}
	return d.Base
}

// WithoutFragment returns the DID without fragment
func (d *DID) WithoutFragment() string {
	return d.Base
}

// Base58Alphabet for decoding multibase z (base58btc)
const Base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// base58Index is precomputed at package init to avoid rebuilding on every DecodeBase58 call
var base58Index = func() map[rune]int64 {
	index := make(map[rune]int64, 58)
	for i, c := range Base58Alphabet {
		index[c] = int64(i)
	}
	return index
}()

// DecodeBase58 decodes a base58btc string.
// Uses the standard algorithm: count leading '1's (each = one zero byte),
// decode remaining chars to big.Int, prepend exactly that many zero bytes.
func DecodeBase58(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base58 input")
	}

	// Count leading '1' characters (each represents a leading zero byte)
	leadingZeros := 0
	for _, c := range s {
		if c != '1' {
			break
		}
		leadingZeros++
	}

	// Decode remaining characters (after leading 1s) to big.Int
	// Reuse a single big.Int for the value to avoid allocations
	bi := big.NewInt(0)
	base := big.NewInt(58)
	valBig := new(big.Int)
	for _, c := range s[leadingZeros:] {
		val, ok := base58Index[c]
		if !ok {
			return nil, fmt.Errorf("invalid base58 character: %c", c)
		}
		bi.Mul(bi, base)
		bi.Add(bi, valBig.SetInt64(val))
	}

	// Convert big.Int to bytes (no leading zeros from the math)
	decoded := bi.Bytes()

	// Prepend exactly leadingZeros zero bytes
	result := make([]byte, leadingZeros+len(decoded))
	copy(result[leadingZeros:], decoded)

	return result, nil
}

// DeriveEd25519FromDIDKey derives the Ed25519 public key from a did:key
// did:key format: did:key:z<multibase-encoded-multicodec-key>
// For Ed25519: multicodec prefix is 0xed01
func DeriveEd25519FromDIDKey(did *DID) (ed25519.PublicKey, error) {
	if did.Method != DIDMethodKey {
		return nil, fmt.Errorf("not a did:key: %s", did.Method)
	}

	identifier := did.Identifier
	if !strings.HasPrefix(identifier, "z") {
		return nil, errors.New("did:key identifier must start with 'z' (base58btc)")
	}

	// Decode base58btc (remove 'z' prefix)
	decoded, err := DecodeBase58(identifier[1:])
	if err != nil {
		return nil, fmt.Errorf("decode base58: %w", err)
	}

	// Check multicodec prefix for Ed25519 (0xed, 0x01)
	if len(decoded) < 2 {
		return nil, errors.New("decoded key too short")
	}

	// Ed25519 multicodec: 0xed 0x01 (varint encoded)
	// Raw key follows
	if decoded[0] == 0xed && decoded[1] == 0x01 {
		pubkey := decoded[2:]
		if len(pubkey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 key length: %d", len(pubkey))
		}
		return ed25519.PublicKey(pubkey), nil
	}

	return nil, fmt.Errorf("unsupported key type: multicodec 0x%x 0x%x", decoded[0], decoded[1])
}

// ResolveDIDDocument resolves a DID to its document.
// For did:web, uses the provided context for cancellation and timeout.
func ResolveDIDDocument(ctx context.Context, did *DID) (*IdentityDocument, error) {
	switch did.Method {
	case DIDMethodKey:
		return resolveDIDKey(did)
	case DIDMethodWeb:
		return resolveDIDWeb(ctx, did)
	default:
		return nil, fmt.Errorf("unsupported DID method: %s", did.Method)
	}
}

// resolveDIDKey creates a synthetic DID document for did:key
func resolveDIDKey(did *DID) (*IdentityDocument, error) {
	_, err := DeriveEd25519FromDIDKey(did)
	if err != nil {
		return nil, err
	}

	keyID := did.Base + "#key-1"

	return &IdentityDocument{
		Context: []string{DIDContextURL},
		ID:      did.Base,
		PublicKey: []PublicKeyEntry{
			{
				ID:                 keyID,
				Type:               "Ed25519VerificationKey2020",
				Controller:         did.Base,
				PublicKeyMultibase: did.Identifier,
			},
		},
	}, nil
}

// isPrivateIP checks if an IP address is in a private/internal range
func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	// Check loopback
	if ip.IsLoopback() {
		return true
	}
	// Check link-local
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	// Check private ranges (RFC1918 and RFC4193)
	if ip.IsPrivate() {
		return true
	}
	// Check cloud metadata IP (AWS, GCP, Azure all use this)
	// Note: 169.254.169.254 is also caught by IsLinkLocalUnicast above,
	// but we check explicitly for clarity and defense-in-depth
	if ip.String() == "169.254.169.254" {
		return true
	}
	return false
}

// ssrfSafeTransport is a shared HTTP transport that prevents SSRF attacks
// by validating resolved IPs before connecting. It also blocks redirects.
var ssrfSafeClient = &http.Client{
	Timeout: DIDWebFetchTimeout,
	// Block all redirects - attacker could redirect to internal IPs
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// resolveDIDWeb fetches the DID document from the web
func resolveDIDWeb(ctx context.Context, did *DID) (*IdentityDocument, error) {
	// did:web:example.com -> https://example.com/.well-known/did.json
	// did:web:example.com:path:to -> https://example.com/path/to/did.json
	host := did.Identifier
	path := "/.well-known/did.json"

	// Handle path components (: becomes /)
	if strings.Contains(host, ":") {
		parts := strings.Split(host, ":")
		host = parts[0]
		path = "/" + strings.Join(parts[1:], "/") + "/did.json"
	}

	// URL-decode the host using proper percent-decoding
	var err error
	host, err = url.PathUnescape(host)
	if err != nil {
		return nil, fmt.Errorf("invalid did:web host encoding: %w", err)
	}

	// Handle port if present (e.g., example.com:8443 after decoding from example.com%3A8443)
	port := ""
	if hostOnly, portStr, err := net.SplitHostPort(host); err == nil {
		host = hostOnly
		port = portStr
	}

	// SSRF protection: resolve hostname and check for internal IPs
	// Use context-aware resolver for proper cancellation
	resolver := net.DefaultResolver
	ipAddrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve did:web host: %w", err)
	}
	if len(ipAddrs) == 0 {
		return nil, fmt.Errorf("did:web host has no IP addresses: %s", host)
	}

	// Check ALL resolved IPs - attacker could return mix of public/private
	for _, ipAddr := range ipAddrs {
		if isPrivateIP(ipAddr.IP) {
			return nil, fmt.Errorf("did:web host resolves to internal IP: %s", ipAddr.IP)
		}
	}

	// Use the first validated IP directly to prevent DNS rebinding attacks
	// (TOCTOU: second DNS lookup by http.Client could return different IP)
	validatedIP := ipAddrs[0].IP.String()

	// Construct URL with validated IP as host, including port if specified
	// For IPv6 addresses without explicit port, we must bracket the IP per RFC 3986
	// net.JoinHostPort handles this correctly, but we need to handle the no-port case too
	urlHost := validatedIP
	hostHeader := host
	if port != "" {
		urlHost = net.JoinHostPort(validatedIP, port)
		hostHeader = net.JoinHostPort(host, port)
	} else if strings.Contains(validatedIP, ":") {
		// IPv6 address without port must be bracketed in URL
		urlHost = "[" + validatedIP + "]"
	}
	u := &url.URL{
		Scheme: "https",
		Host:   urlHost,
		Path:   path,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("create did:web request: %w", err)
	}
	// Set Host header to original hostname for TLS SNI and virtual hosting
	req.Host = hostHeader

	resp, err := ssrfSafeClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch did:web document: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // best-effort cleanup

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("did:web document fetch failed: %d", resp.StatusCode)
	}

	// Limit response size to prevent memory exhaustion
	body, err := io.ReadAll(io.LimitReader(resp.Body, DIDWebMaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read did:web document: %w", err)
	}
	if len(body) > DIDWebMaxSize {
		return nil, fmt.Errorf("did:web document too large (max %d bytes)", DIDWebMaxSize)
	}

	// Reject deeply nested JSON to prevent stack exhaustion
	if err := validateJSONDepth(body, maxJSONDepth); err != nil {
		return nil, fmt.Errorf("did:web document: %w", err)
	}

	var doc IdentityDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse did:web document: %w", err)
	}

	// Validate document ID matches requested DID (per W3C DID spec)
	if doc.ID != did.Base {
		return nil, fmt.Errorf("did:web document ID %q does not match requested DID %q", doc.ID, did.Base)
	}

	return &doc, nil
}

// Challenge represents an identity challenge
type Challenge struct {
	Nick      string
	Server    string
	Timestamp int64
	Raw       string
}

// GenerateChallenge creates a new identity challenge
func GenerateChallenge(nick, server string) *Challenge {
	ts := time.Now().UnixNano()
	return &Challenge{
		Nick:      nick,
		Server:    server,
		Timestamp: ts,
		Raw:       fmt.Sprintf("irc:%s@%s:%d", nick, server, ts),
	}
}

// ParseChallenge parses a challenge string
// Format: irc:<nick>@<server>:<timestamp>
func ParseChallenge(s string) (*Challenge, error) {
	if !strings.HasPrefix(s, "irc:") {
		return nil, errors.New("challenge must start with 'irc:'")
	}

	rest := s[4:]

	// Find the last colon (timestamp separator)
	lastColon := strings.LastIndex(rest, ":")
	if lastColon == -1 {
		return nil, errors.New("invalid challenge format: missing timestamp")
	}

	tsStr := rest[lastColon+1:]
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid timestamp: %w", err)
	}

	// Split nick@server
	nickServer := rest[:lastColon]
	atIdx := strings.Index(nickServer, "@")
	if atIdx == -1 {
		return nil, errors.New("invalid challenge format: missing @")
	}

	nick := nickServer[:atIdx]
	server := nickServer[atIdx+1:]
	if nick == "" {
		return nil, errors.New("invalid challenge format: empty nick")
	}
	if server == "" {
		return nil, errors.New("invalid challenge format: empty server")
	}

	return &Challenge{
		Nick:      nick,
		Server:    server,
		Timestamp: ts,
		Raw:       s,
	}, nil
}

// IsValid checks if the challenge is still valid (not expired and not far-future)
func (c *Challenge) IsValid() bool {
	challengeTime := time.Unix(0, c.Timestamp)
	age := time.Since(challengeTime)
	// Reject if too old (expired) OR too far in future (clock skew tolerance: 30s)
	// Far-future timestamps would otherwise pass indefinitely since age would be negative
	return age >= -30*time.Second && age < ChallengeValidity
}

// Matches checks if the challenge matches expected nick and server
// Uses constant-time comparison after case normalization to prevent timing leaks
func (c *Challenge) Matches(nick, server string) bool {
	nickMatch := subtle.ConstantTimeCompare(
		[]byte(strings.ToLower(c.Nick)), []byte(strings.ToLower(nick)),
	) == 1
	serverMatch := subtle.ConstantTimeCompare(
		[]byte(strings.ToLower(c.Server)), []byte(strings.ToLower(server)),
	) == 1
	return nickMatch && serverMatch
}

// VerifyIdentityProof verifies an identity document's proof
func VerifyIdentityProof(doc *IdentityDocument, expectedNick, expectedServer string) error {
	if doc.Proof == nil {
		return errors.New("verify identity: document has no proof")
	}

	// Parse and validate challenge
	challenge, err := ParseChallenge(doc.Proof.Challenge)
	if err != nil {
		return fmt.Errorf("invalid challenge: %w", err)
	}

	if !challenge.IsValid() {
		return errors.New("verify identity: challenge expired")
	}

	if !challenge.Matches(expectedNick, expectedServer) {
		return errors.New("verify identity: challenge does not match nick/server")
	}

	// Parse DID from document
	did, err := ParseDID(doc.ID)
	if err != nil {
		return fmt.Errorf("invalid DID: %w", err)
	}

	// Get public key based on DID method
	var pubkey ed25519.PublicKey
	switch did.Method {
	case DIDMethodKey:
		pubkey, err = DeriveEd25519FromDIDKey(did)
		if err != nil {
			return fmt.Errorf("derive key from did:key: %w", err)
		}
	case DIDMethodWeb:
		// For did:web, we need to resolve the document and get the key
		pubkey, err = resolveVerificationMethod(doc, doc.Proof.VerificationMethod)
		if err != nil {
			return fmt.Errorf("resolve verification method: %w", err)
		}
	default:
		return fmt.Errorf("unsupported DID method: %s", did.Method)
	}

	// Verify signature
	if doc.Proof.Type != ProofTypeEd25519Sig2020 {
		return fmt.Errorf("unsupported proof type: %s", doc.Proof.Type)
	}

	// Decode signature
	sig, err := decodeProofValue(doc.Proof.ProofValue)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}

	// Validate signature length (Ed25519 signatures are exactly 64 bytes)
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature length: got %d, want %d", len(sig), ed25519.SignatureSize)
	}

	// Build signing input per W3C Data Integrity spec for Ed25519Signature2020:
	// signingInput = hash(canonicalize(proof_options)) || hash(canonicalize(document))
	signingInput, err := dataIntegritySigningInput(doc)
	if err != nil {
		return fmt.Errorf("compute signing input: %w", err)
	}

	if !ed25519.Verify(pubkey, signingInput, sig) {
		return errors.New("verify identity: signature verification failed")
	}

	return nil
}

// resolveVerificationMethod gets the public key for a verification method
func resolveVerificationMethod(doc *IdentityDocument, method string) (ed25519.PublicKey, error) {
	// Parse verification method DID
	vmDID, err := ParseDID(method)
	if err != nil {
		return nil, err
	}

	// Parse the document's DID for validation
	docDID, err := ParseDID(doc.ID)
	if err != nil {
		return nil, fmt.Errorf("invalid document ID: %w", err)
	}

	// If it's a did:key, validate it belongs to this document
	if vmDID.Method == DIDMethodKey {
		// For did:web documents, external did:key references must be listed in publicKey array
		// to prevent attackers from using arbitrary keys.
		//
		// NOTE: This authorization check verifies the did:key is listed in the document,
		// but the actual public key is derived directly from the DID via DeriveEd25519FromDIDKey,
		// not from the document's publicKeyMultibase. This ensures cryptographic binding between
		// the DID and key material regardless of what the document claims. The check here serves
		// as a policy gate (did the document author intend this key to be authorized?), not a
		// source of key material.
		if docDID.Method == DIDMethodWeb {
			// Check if this did:key is authorized by the document
			found := false
			for _, pk := range doc.PublicKey {
				if pk.ID == method || pk.Controller == vmDID.Base {
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("verification method %s not authorized by document %s", method, doc.ID)
			}
		}
		return DeriveEd25519FromDIDKey(vmDID)
	}

	// Otherwise look in document's publicKey array
	for _, pk := range doc.PublicKey {
		if pk.ID == method {
			if pk.PublicKeyMultibase == "" {
				return nil, errors.New("public key entry missing publicKeyMultibase")
			}

			// Parse multibase key
			if !strings.HasPrefix(pk.PublicKeyMultibase, "z") {
				return nil, errors.New("only base58btc (z) multibase supported")
			}

			decoded, err := DecodeBase58(pk.PublicKeyMultibase[1:])
			if err != nil {
				return nil, err
			}

			// Ed25519VerificationKey2020 keys MUST include multicodec prefix (0xed 0x01)
			// per W3C DID spec. Reject keys without prefix to avoid ambiguity.
			if len(decoded) < 2 || decoded[0] != 0xed || decoded[1] != 0x01 {
				return nil, errors.New("Ed25519 key missing required multicodec prefix (0xed01)")
			}
			decoded = decoded[2:]

			if len(decoded) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("invalid key length: %d", len(decoded))
			}

			return ed25519.PublicKey(decoded), nil
		}
	}

	return nil, fmt.Errorf("verification method not found: %s", method)
}

// dataIntegritySigningInput computes the signing input per W3C Data Integrity spec.
// For Ed25519Signature2020: signingInput = hash(canonicalize(proof_options)) || hash(canonicalize(document))
// where proof_options is the proof without proofValue, and document is the doc without proof.
func dataIntegritySigningInput(doc *IdentityDocument) ([]byte, error) {
	if doc.Proof == nil {
		return nil, errors.New("document has no proof")
	}

	// Create proof options (proof without proofValue)
	proofOptions := &Proof{
		Type:               doc.Proof.Type,
		Created:            doc.Proof.Created,
		VerificationMethod: doc.Proof.VerificationMethod,
		Challenge:          doc.Proof.Challenge,
		ProofPurpose:       doc.Proof.ProofPurpose,
		// ProofValue intentionally omitted
	}

	proofOptionsJSON, err := CanonicalJSON(proofOptions)
	if err != nil {
		return nil, fmt.Errorf("canonical proof options: %w", err)
	}

	// Create document without proof
	docCopy := *doc
	docCopy.Proof = nil

	docJSON, err := CanonicalJSON(&docCopy)
	if err != nil {
		return nil, fmt.Errorf("canonical document: %w", err)
	}

	// Hash both and concatenate
	proofHash := sha256.Sum256(proofOptionsJSON)
	docHash := sha256.Sum256(docJSON)

	signingInput := make([]byte, 64)
	copy(signingInput[:32], proofHash[:])
	copy(signingInput[32:], docHash[:])

	return signingInput, nil
}

// decodeProofValue decodes the proof value using multibase or base64.
// Supports z prefix (base58btc) per W3C Data Integrity spec.
// Falls back to raw base64 for legacy format if no recognized multibase prefix.
//
// NOTE: If an unrecognized multibase prefix is present (e.g., 'u' for base64url),
// the fallback to raw base64 will likely produce garbage bytes that fail signature
// verification downstream. This is intentional: we support the W3C-specified 'z' prefix
// and legacy base64, rejecting anything else via cryptographic failure rather than
// explicit prefix checking. This keeps the code simple while remaining secure.
func decodeProofValue(value string) ([]byte, error) {
	// Check for multibase prefix (z = base58btc)
	if strings.HasPrefix(value, "z") {
		return DecodeBase58(value[1:])
	}

	// No recognized multibase prefix; assume raw base64 (legacy format)
	return base64.StdEncoding.DecodeString(value)
}

// CreateIdentityProof creates a signed identity document
// verificationMethod should be the full key ID (e.g., "did:key:z...#key-1" or "did:web:example.com#key-1")
// If empty, defaults to did + "#key-1" (conventional for did:key)
//
// Ed25519 signatures use deterministic nonces per RFC 8032 - no external RNG is needed
// for signing. The nonce is derived from the private key and message, making signatures
// reproducible and eliminating nonce-reuse vulnerabilities.
func CreateIdentityProof(did string, verificationMethod string, challenge string, privKey ed25519.PrivateKey) (*IdentityDocument, error) {
	doc := &IdentityDocument{
		Context: []string{DIDContextURL, IdentityContextURL},
		ID:      did,
	}

	// Use provided verificationMethod or default to conventional key-1
	if verificationMethod == "" {
		verificationMethod = did + "#key-1"
	}

	// Construct proof options (without proofValue) per W3C Data Integrity spec
	doc.Proof = &Proof{
		Type:               ProofTypeEd25519Sig2020,
		Created:            time.Now().UTC().Format(time.RFC3339),
		VerificationMethod: verificationMethod,
		Challenge:          challenge,
		ProofPurpose:       "authentication",
		ProofValue:         "", // Will be set after signing
	}

	// Compute signing input per W3C Data Integrity spec:
	// signingInput = hash(canonicalize(proof_options)) || hash(canonicalize(document))
	signingInput, err := dataIntegritySigningInput(doc)
	if err != nil {
		return nil, fmt.Errorf("compute signing input: %w", err)
	}

	sig := ed25519.Sign(privKey, signingInput)
	doc.Proof.ProofValue = "z" + EncodeBase58(sig)

	return doc, nil
}

// EncodeBase58 encodes bytes to base58btc
func EncodeBase58(data []byte) string {
	if len(data) == 0 {
		return ""
	}

	// Count leading zeros
	zeros := 0
	for _, b := range data {
		if b != 0 {
			break
		}
		zeros++
	}

	// Convert to base58
	size := len(data)*138/100 + 1
	buf := make([]byte, size)
	high := size - 1

	for _, b := range data {
		carry := int(b)
		for j := size - 1; j > high || carry != 0; j-- {
			carry += 256 * int(buf[j])
			buf[j] = byte(carry % 58)
			carry /= 58
			if j <= high {
				high = j - 1
			}
		}
	}

	// Skip leading zeros in output
	for high < size-1 && buf[high+1] == 0 {
		high++
	}

	// Build result
	var result strings.Builder
	for i := 0; i < zeros; i++ {
		result.WriteByte('1')
	}
	for i := high + 1; i < size; i++ {
		result.WriteByte(Base58Alphabet[buf[i]])
	}

	return result.String()
}

// CreateDIDKey creates a did:key from an Ed25519 public key
func CreateDIDKey(pubkey ed25519.PublicKey) string {
	// Prepend multicodec prefix for Ed25519 (0xed, 0x01)
	// Use explicit copy to avoid modifying caller's slice backing array
	data := make([]byte, 2+len(pubkey))
	data[0], data[1] = 0xed, 0x01
	copy(data[2:], pubkey)
	// Encode as base58btc with 'z' prefix
	return "did:key:z" + EncodeBase58(data)
}
