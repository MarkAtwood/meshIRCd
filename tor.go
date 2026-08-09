package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TorConfig holds Tor-related configuration
type TorConfig struct {
	SOCKSAddr   string // SOCKS5 proxy address (e.g., "127.0.0.1:9050")
	ControlAddr string // Control port address (e.g., "127.0.0.1:9051")
	ControlPass string // Control port password (hashed or plaintext)
	CookiePath  string // Path to control_auth_cookie file
	DataDir     string // Directory for hidden service keys
}

// TorDialer provides SOCKS5 dialing through Tor
type TorDialer struct {
	socksAddr string
}

// NewTorDialer creates a dialer that routes through Tor SOCKS5
func NewTorDialer(socksAddr string) *TorDialer {
	if socksAddr == "" {
		socksAddr = "127.0.0.1:9050"
	}
	return &TorDialer{socksAddr: socksAddr}
}

// DialContext connects through Tor SOCKS5 proxy
func (d *TorDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("unsupported network: %s", network)
	}

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid address: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("invalid port: %w", err)
	}

	// Connect to SOCKS5 proxy
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", d.socksAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to tor socks: %w", err)
	}

	// Set deadline from context
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}

	// SOCKS5 handshake
	if err := socks5Handshake(conn, host, port); err != nil {
		conn.Close()
		return nil, err
	}

	// Clear deadline after handshake
	conn.SetDeadline(time.Time{})

	return conn, nil
}

// socks5Handshake performs SOCKS5 connection through proxy
func socks5Handshake(conn net.Conn, host string, port int) error {
	// Send greeting: version 5, 1 auth method (no auth)
	_, err := conn.Write([]byte{0x05, 0x01, 0x00})
	if err != nil {
		return fmt.Errorf("socks5 greeting: %w", err)
	}

	// Read response
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("socks5 greeting response: %w", err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		return fmt.Errorf("socks5 auth failed: %v", resp)
	}

	// Send connect request
	req := []byte{
		0x05,       // version
		0x01,       // connect
		0x00,       // reserved
		0x03,       // domain name
		byte(len(host)),
	}
	req = append(req, []byte(host)...)
	req = append(req, byte(port>>8), byte(port))

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 connect: %w", err)
	}

	// Read response (minimum 10 bytes for IPv4)
	resp = make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("socks5 connect response: %w", err)
	}

	if resp[0] != 0x05 {
		return errors.New("socks5 version mismatch")
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed: code %d", resp[1])
	}

	// Handle variable-length address in response
	switch resp[3] {
	case 0x01: // IPv4 - already read
	case 0x03: // Domain - need to read length + domain + port
		domainLen := int(resp[4])
		extra := make([]byte, domainLen+2-5) // already read 5 bytes of payload
		if _, err := io.ReadFull(conn, extra); err != nil {
			return fmt.Errorf("socks5 domain response: %w", err)
		}
	case 0x04: // IPv6 - need 16 + 2 bytes, already read 6
		extra := make([]byte, 12)
		if _, err := io.ReadFull(conn, extra); err != nil {
			return fmt.Errorf("socks5 ipv6 response: %w", err)
		}
	}

	return nil
}

// IsOnionAddress returns true if the address is a .onion address
func IsOnionAddress(host string) bool {
	return strings.HasSuffix(strings.ToLower(host), ".onion")
}

// HiddenService manages a Tor hidden service
type HiddenService struct {
	controlAddr string
	controlConn net.Conn
	authCookie  []byte
	password    string

	mu       sync.Mutex
	onionAddr string
	running   bool
}

// NewHiddenService creates a hidden service manager
func NewHiddenService(cfg TorConfig) (*HiddenService, error) {
	hs := &HiddenService{
		controlAddr: cfg.ControlAddr,
		password:    cfg.ControlPass,
	}

	// Load auth cookie if specified
	if cfg.CookiePath != "" {
		cookie, err := os.ReadFile(cfg.CookiePath)
		if err != nil {
			return nil, fmt.Errorf("read tor cookie: %w", err)
		}
		hs.authCookie = cookie
	}

	return hs, nil
}

// Start creates an ephemeral hidden service pointing to localPort
func (hs *HiddenService) Start(localPort int) (string, error) {
	hs.mu.Lock()
	defer hs.mu.Unlock()

	if hs.running {
		return hs.onionAddr, nil
	}

	// Connect to control port
	conn, err := net.Dial("tcp", hs.controlAddr)
	if err != nil {
		return "", fmt.Errorf("connect to tor control: %w", err)
	}
	hs.controlConn = conn

	reader := bufio.NewReader(conn)

	// Authenticate
	if err := hs.authenticate(conn, reader); err != nil {
		conn.Close()
		return "", err
	}

	// Create ephemeral hidden service
	// ADD_ONION NEW:ED25519-V3 Port=6697,127.0.0.1:6697
	cmd := fmt.Sprintf("ADD_ONION NEW:ED25519-V3 Port=%d,127.0.0.1:%d\r\n", localPort, localPort)
	if _, err := conn.Write([]byte(cmd)); err != nil {
		conn.Close()
		return "", fmt.Errorf("send ADD_ONION: %w", err)
	}

	// Parse response
	onion, err := hs.parseAddOnionResponse(reader)
	if err != nil {
		conn.Close()
		return "", err
	}

	hs.onionAddr = onion + ".onion"
	hs.running = true

	return hs.onionAddr, nil
}

// authenticate handles Tor control port authentication
func (hs *HiddenService) authenticate(conn net.Conn, reader *bufio.Reader) error {
	var authCmd string

	if hs.authCookie != nil {
		// Cookie auth
		authCmd = fmt.Sprintf("AUTHENTICATE %s\r\n", hex.EncodeToString(hs.authCookie))
	} else if hs.password != "" {
		// Password auth
		authCmd = fmt.Sprintf("AUTHENTICATE \"%s\"\r\n", hs.password)
	} else {
		// Try no auth
		authCmd = "AUTHENTICATE\r\n"
	}

	if _, err := conn.Write([]byte(authCmd)); err != nil {
		return fmt.Errorf("send auth: %w", err)
	}

	line, err := reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("read auth response: %w", err)
	}

	if !strings.HasPrefix(line, "250") {
		return fmt.Errorf("tor auth failed: %s", strings.TrimSpace(line))
	}

	return nil
}

// parseAddOnionResponse parses the ADD_ONION response
func (hs *HiddenService) parseAddOnionResponse(reader *bufio.Reader) (string, error) {
	var serviceID string

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("read ADD_ONION response: %w", err)
		}
		line = strings.TrimSpace(line)

		if strings.HasPrefix(line, "250-ServiceID=") {
			serviceID = strings.TrimPrefix(line, "250-ServiceID=")
		} else if strings.HasPrefix(line, "250 OK") {
			break
		} else if strings.HasPrefix(line, "5") {
			return "", fmt.Errorf("ADD_ONION failed: %s", line)
		}
	}

	if serviceID == "" {
		return "", errors.New("no ServiceID in ADD_ONION response")
	}

	return serviceID, nil
}

// Stop removes the hidden service
func (hs *HiddenService) Stop() error {
	hs.mu.Lock()
	defer hs.mu.Unlock()

	if !hs.running || hs.controlConn == nil {
		return nil
	}

	// DEL_ONION <serviceID>
	serviceID := strings.TrimSuffix(hs.onionAddr, ".onion")
	cmd := fmt.Sprintf("DEL_ONION %s\r\n", serviceID)
	hs.controlConn.Write([]byte(cmd))

	hs.controlConn.Close()
	hs.controlConn = nil
	hs.running = false
	hs.onionAddr = ""

	return nil
}

// OnionAddress returns the .onion address
func (hs *HiddenService) OnionAddress() string {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	return hs.onionAddr
}

// GenerateOnionKeyfile creates a persistent hidden service key
// (for non-ephemeral services)
func GenerateOnionKeyfile(dir string) (string, error) {
	keyPath := filepath.Join(dir, "hs_ed25519_secret_key")

	// Check if key already exists
	if _, err := os.Stat(keyPath); err == nil {
		// Load existing - parse onion address from public key
		return loadOnionAddress(dir)
	}

	// Generate new Ed25519 key for hidden service
	// Tor uses a specific format for hs_ed25519_secret_key
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return "", fmt.Errorf("generate seed: %w", err)
	}

	// Tor's secret key format: "== ed25519v1-secret: type0 ==" header + expanded key
	// This is complex - for now, recommend using ephemeral services
	return "", errors.New("persistent onion keys not implemented - use ephemeral service via control port")
}

func loadOnionAddress(dir string) (string, error) {
	hostnamePath := filepath.Join(dir, "hostname")
	data, err := os.ReadFile(hostnamePath)
	if err != nil {
		return "", fmt.Errorf("read hostname: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

// TorClientListener handles IRC clients connecting via Tor hidden service
// These clients get anonymous _tor_<id> nicks
type TorClientListener struct {
	listener  net.Listener
	tlsConfig *tls.Config
	server    *Server
}

// NewTorClientListener creates a listener for Tor clients
func NewTorClientListener(addr string, tlsConfig *tls.Config, server *Server) (*TorClientListener, error) {
	listener, err := tls.Listen("tcp", addr, tlsConfig)
	if err != nil {
		return nil, err
	}

	return &TorClientListener{
		listener:  listener,
		tlsConfig: tlsConfig,
		server:    server,
	}, nil
}

// Start begins accepting Tor client connections
func (t *TorClientListener) Start() {
	go t.acceptLoop()
}

func (t *TorClientListener) acceptLoop() {
	for {
		conn, err := t.listener.Accept()
		if err != nil {
			if !strings.Contains(err.Error(), "use of closed") {
				// Log error but continue
			}
			return
		}
		go t.handleTorClient(conn)
	}
}

func (t *TorClientListener) handleTorClient(conn net.Conn) {
	// Generate random anonymous nick
	id := generateTorID()
	nick := "_tor_" + id

	client := newTorClient(conn, t.server, nick)

	// Start write loop
	go client.writeLoop()
	go client.readLoop()
}

// generateTorID creates a random 8-char identifier for Tor users
func generateTorID() string {
	b := make([]byte, 4)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Addr returns the listener address
func (t *TorClientListener) Addr() net.Addr {
	return t.listener.Addr()
}

// Close closes the Tor client listener
func (t *TorClientListener) Close() error {
	return t.listener.Close()
}

// newTorClient creates a pre-registered anonymous Tor client
func newTorClient(conn net.Conn, server *Server, nick string) *Client {
	client := &Client{
		conn:          conn,
		server:        server,
		send:          make(chan string, 256),
		nick:          nick,
		user:          nick,
		realname:      "Tor User",
		hostname:      server.name, // cloaked
		registered:    true,        // pre-registered
		modes:         make(map[rune]bool),
		channels:      make(map[string]*Channel),
		signon:        time.Now(),
		lastActive:    time.Now(),
		caps:          make(map[string]bool),
		monitor:       make(map[string]bool),
		watch:         make(map[string]bool),
		floodTokens:   10,
		floodLastTime: time.Now(),
	}

	// Register with server
	server.mu.Lock()
	for server.clients[strings.ToLower(nick)] != nil {
		// Nick collision - regenerate
		nick = "_tor_" + generateTorID()
		client.nick = nick
		client.user = nick
	}
	server.clients[strings.ToLower(nick)] = client
	server.mu.Unlock()

	// Send welcome
	client.SendNumeric(RPL_WELCOME, fmt.Sprintf(":Welcome to the %s IRC Network %s (via Tor)", server.network, client.Prefix()))
	client.SendNumeric(RPL_YOURHOST, fmt.Sprintf(":Your host is %s, running version %s", server.name, serverVersion))
	client.SendNumeric(RPL_CREATED, fmt.Sprintf(":This server was created %s", server.created.Format(time.RFC1123)))
	client.SendNumeric(RPL_MYINFO, fmt.Sprintf("%s %s iowrs biklmnopstv bklov", server.name, serverVersion))
	client.SendNumeric(RPL_ISUPPORT, "CASEMAPPING=ascii CHANTYPES=# CHANMODES=b,k,l,imnpst NICKLEN=30 CHANNELLEN=50 TOPICLEN=390 PREFIX=(ov)@+ MONITOR=100 WATCH=100 NETWORK="+server.network+" CHATHISTORY=500 :are supported by this server")
	server.handleLUSERS(client)
	server.sendMOTD(client)

	// Notify watchers and federation
	server.notifyWatchers(client, true)
	if server.federation != nil {
		server.federation.BroadcastUserOnline(client)
	}

	return client
}
