package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSHServer wraps an SSH server that speaks IRC over SSH channels
type SSHServer struct {
	config     *ssh.ServerConfig
	listener   net.Listener
	ircServer  *Server
	httpClient *http.Client
}

// NewSSHServer creates an SSH server for IRC
func NewSSHServer(hostKeyPath string, ircServer *Server) (*SSHServer, error) {
	s := &SSHServer{
		ircServer:  ircServer,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}

	// Load or generate host key
	hostKey, err := loadOrGenerateHostKey(hostKeyPath)
	if err != nil {
		return nil, fmt.Errorf("host key: %w", err)
	}

	s.config = &ssh.ServerConfig{
		PublicKeyCallback: s.publicKeyCallback,
	}
	s.config.AddHostKey(hostKey)

	return s, nil
}

// publicKeyCallback handles SSH public key authentication
// We accept all keys here; verification against GitHub happens after username is known
func (s *SSHServer) publicKeyCallback(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	fingerprint := fingerprintKey(key)

	return &ssh.Permissions{
		Extensions: map[string]string{
			"pubkey-data": base64.StdEncoding.EncodeToString(key.Marshal()),
			"pubkey-type": key.Type(),
			"fingerprint": fingerprint,
			"username":    conn.User(), // GitHub username claim
		},
	}, nil
}

// Listen starts the SSH server
func (s *SSHServer) Listen(addr string) error {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.listener = listener
	log.Printf("SSH server listening on %s", addr)

	go s.acceptLoop()
	return nil
}

// acceptLoop handles incoming SSH connections
func (s *SSHServer) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if !strings.Contains(err.Error(), "use of closed") {
				log.Printf("SSH accept error: %v", err)
			}
			return
		}
		go s.handleConnection(conn)
	}
}

// handleConnection handles a single SSH connection
func (s *SSHServer) handleConnection(netConn net.Conn) {
	sshConn, chans, reqs, err := ssh.NewServerConn(netConn, s.config)
	if err != nil {
		log.Printf("SSH handshake failed: %v", err)
		return
	}
	defer sshConn.Close()

	// Discard global requests
	go ssh.DiscardRequests(reqs)

	// Extract auth info from permissions
	username := sshConn.Permissions.Extensions["username"]
	fingerprint := sshConn.Permissions.Extensions["fingerprint"]
	pubkeyData := sshConn.Permissions.Extensions["pubkey-data"]

	pubkeyBytes, err := base64.StdEncoding.DecodeString(pubkeyData)
	if err != nil {
		log.Printf("SSH decode pubkey failed: %v", err)
		return
	}

	pubkey, err := ssh.ParsePublicKey(pubkeyBytes)
	if err != nil {
		log.Printf("SSH parse pubkey failed: %v", err)
		return
	}

	// Verify against GitHub if username provided
	verified := false
	if username != "" {
		verified = s.verifyGitHubKey(username, pubkey)
	}

	// Handle channels
	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			newChannel.Reject(ssh.UnknownChannelType, "only session channels supported")
			continue
		}

		channel, requests, err := newChannel.Accept()
		if err != nil {
			log.Printf("SSH channel accept failed: %v", err)
			continue
		}

		// Handle session requests (pty, shell, etc.)
		go s.handleRequests(requests)

		// Handle IRC over this channel
		go s.handleIRC(channel, sshConn.RemoteAddr(), username, fingerprint, verified)
	}
}

// handleRequests handles SSH session requests
func (s *SSHServer) handleRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "shell", "pty-req":
			req.Reply(true, nil)
		default:
			req.Reply(false, nil)
		}
	}
}

// handleIRC handles IRC protocol over an SSH channel
func (s *SSHServer) handleIRC(channel ssh.Channel, remoteAddr net.Addr, username, fingerprint string, verified bool) {
	defer channel.Close()

	// Determine nick
	var nick string
	if verified {
		nick = username + "_github"
	} else {
		// Use truncated fingerprint with leading underscore
		fp := fingerprint
		if len(fp) > 8 {
			fp = fp[:8]
		}
		nick = "_ssh_" + fp
	}

	// Wrap SSH channel as net.Conn
	conn := &sshChannelConn{
		Channel:    channel,
		remoteAddr: remoteAddr,
	}

	// Create IRC client using the standard pattern
	client := &Client{
		conn:          conn,
		server:        s.ircServer,
		send:          make(chan string, 256),
		nick:          nick,
		user:          nick,
		realname:      fmt.Sprintf("SSH user (%s)", fingerprint),
		hostname:      s.ircServer.name, // cloaked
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

	// Set verified mode if GitHub-verified
	if verified {
		client.modes['r'] = true
		client.account = "github:" + username
	}

	// Register client with server
	s.ircServer.mu.Lock()
	existing := s.ircServer.clients[strings.ToLower(nick)]
	if existing != nil {
		s.ircServer.mu.Unlock()
		// Nick collision - generate unique suffix
		nick = nick + "_" + fingerprint[:4]
		client.nick = nick
		client.user = nick
		s.ircServer.mu.Lock()
	}
	s.ircServer.clients[strings.ToLower(nick)] = client
	s.ircServer.mu.Unlock()

	// Start write loop
	go client.writeLoop()

	// Send welcome (client is already registered via SSH auth)
	client.registered = true
	client.SendNumeric(RPL_WELCOME, fmt.Sprintf(":Welcome to the %s IRC Network %s", s.ircServer.network, client.Prefix()))
	client.SendNumeric(RPL_YOURHOST, fmt.Sprintf(":Your host is %s, running version %s", s.ircServer.name, serverVersion))
	client.SendNumeric(RPL_CREATED, fmt.Sprintf(":This server was created %s", s.ircServer.created.Format(time.RFC1123)))
	client.SendNumeric(RPL_MYINFO, fmt.Sprintf("%s %s iowrs biklmnopstv bklov", s.ircServer.name, serverVersion))
	client.SendNumeric(RPL_ISUPPORT, "CASEMAPPING=ascii CHANTYPES=# CHANMODES=b,k,l,imnpst NICKLEN=30 CHANNELLEN=50 TOPICLEN=390 PREFIX=(ov)@+ MONITOR=100 WATCH=100 NETWORK="+s.ircServer.network+" CHATHISTORY=500 :are supported by this server")
	s.ircServer.handleLUSERS(client)
	s.ircServer.sendMOTD(client)

	// Broadcast to federation if enabled
	if s.ircServer.federation != nil {
		s.ircServer.federation.BroadcastUserOnline(client)
	}

	// Auto-join default channel
	s.ircServer.handleJOIN(client, &Message{Command: "JOIN", Params: []string{"##"}})

	// Read IRC commands
	reader := bufio.NewReader(channel)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err != io.EOF {
				log.Printf("SSH IRC read error: %v", err)
			}
			break
		}

		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}

		msg := parseMessage(line)
		if msg == nil {
			continue
		}

		s.ircServer.handleMessage(client, msg)
	}

	// Cleanup
	s.ircServer.removeClient(client)
}

// verifyGitHubKey checks if the public key is in github.com/<user>.keys
func (s *SSHServer) verifyGitHubKey(username string, key ssh.PublicKey) bool {
	url := fmt.Sprintf("https://github.com/%s.keys", username)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return false
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		log.Printf("GitHub keys fetch failed for %s: %v", username, err)
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return false
	}

	// Read and parse keys
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB limit
	if err != nil {
		return false
	}

	keyToFind := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))

	lines := strings.Split(string(body), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Compare key material (ignore comments)
		if keysEqual(line, keyToFind) {
			log.Printf("SSH key verified for GitHub user: %s", username)
			return true
		}
	}

	return false
}

// keysEqual compares two authorized_keys format keys (ignoring comments)
func keysEqual(a, b string) bool {
	partsA := strings.Fields(a)
	partsB := strings.Fields(b)

	if len(partsA) < 2 || len(partsB) < 2 {
		return false
	}

	// Compare type and key material
	return partsA[0] == partsB[0] && partsA[1] == partsB[1]
}

// fingerprintKey returns a short fingerprint for display
func fingerprintKey(key ssh.PublicKey) string {
	hash := sha256.Sum256(key.Marshal())
	return base64.RawURLEncoding.EncodeToString(hash[:])[:12]
}

// loadOrGenerateHostKey loads or creates an SSH host key
func loadOrGenerateHostKey(path string) (ssh.Signer, error) {
	// Try to load existing key
	data, err := os.ReadFile(path)
	if err == nil {
		return ssh.ParsePrivateKey(data)
	}

	if !os.IsNotExist(err) {
		return nil, err
	}

	// Generate new Ed25519 key
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	// Create signer first to validate key
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}

	// Marshal private key to OpenSSH format
	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, err
	}

	// Write private key
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}

	// Encode PEM block
	pemData := marshalPEMBlock(pemBlock)
	if err := os.WriteFile(path, pemData, 0600); err != nil {
		return nil, err
	}

	log.Printf("Generated new SSH host key: %s", path)
	return signer, nil
}

// marshalPEMBlock encodes a PEM block to bytes
func marshalPEMBlock(block *pem.Block) []byte {
	return pem.EncodeToMemory(block)
}

// sshChannelConn wraps an SSH channel to implement net.Conn
type sshChannelConn struct {
	ssh.Channel
	remoteAddr net.Addr
}

func (c *sshChannelConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (c *sshChannelConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *sshChannelConn) SetDeadline(t time.Time) error {
	return nil
}

func (c *sshChannelConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *sshChannelConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// Close closes the SSH server
func (s *SSHServer) Close() error {
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}
