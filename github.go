package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GitHubOAuthConfig holds configuration for GitHub OAuth device flow.
// Note: ClientSecret is loaded for forward compatibility (e.g., web flow) but
// is not used by the device flow, which is designed for public clients (RFC 8628).
type GitHubOAuthConfig struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// GitHubClient wraps GitHub OAuth configuration with a shared HTTP client
// for connection pooling. Use NewGitHubClient to create instances.
type GitHubClient struct {
	config     *GitHubOAuthConfig
	client     *http.Client
	mu         sync.Mutex // guards retryAfter
	retryAfter time.Time  // rate limit backoff deadline
}

// NewGitHubClient creates a GitHubClient with a shared HTTP client configured
// for connection pooling. This avoids creating new TCP connections and TLS
// handshakes for each API call, improving performance under load.
func NewGitHubClient(config *GitHubOAuthConfig) *GitHubClient {
	return &GitHubClient{
		config: config,
		client: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        100,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     90 * time.Second,
				DisableCompression:  false,
			},
		},
	}
}

// Config returns the OAuth configuration.
func (gc *GitHubClient) Config() *GitHubOAuthConfig {
	return gc.config
}

// HTTPClient returns the shared HTTP client for use by other components.
func (gc *GitHubClient) HTTPClient() *http.Client {
	return gc.client
}

// LoadGitHubOAuthConfig loads GitHub OAuth configuration from flags, env vars, or config file.
// Priority: flags > env vars > config file
func LoadGitHubOAuthConfig(flagClientID, flagClientSecret, dataDir string) *GitHubOAuthConfig {
	config := &GitHubOAuthConfig{}

	// Try flags first
	if flagClientID != "" {
		config.ClientID = flagClientID
	}
	if flagClientSecret != "" {
		config.ClientSecret = flagClientSecret
	}

	// Fall back to environment variables
	if config.ClientID == "" {
		config.ClientID = os.Getenv("GITHUB_CLIENT_ID")
	}
	if config.ClientSecret == "" {
		config.ClientSecret = os.Getenv("GITHUB_CLIENT_SECRET")
	}

	// Fall back to config file
	if config.ClientID == "" || config.ClientSecret == "" {
		configPath := filepath.Join(dataDir, "github-oauth.json")
		data, readErr := os.ReadFile(configPath)
		if readErr == nil {
			var fileConfig GitHubOAuthConfig
			if unmarshalErr := json.Unmarshal(data, &fileConfig); unmarshalErr != nil {
				// Log warning when file exists but can't be parsed - user likely has a typo
				log.Printf("warning: github-oauth.json exists but contains invalid JSON: %v (using env vars only)", unmarshalErr)
			} else {
				if config.ClientID == "" {
					config.ClientID = fileConfig.ClientID
				}
				if config.ClientSecret == "" {
					config.ClientSecret = fileConfig.ClientSecret
				}
			}
		} else if !os.IsNotExist(readErr) {
			// Log warning if file exists but can't be read (permission issues, etc.)
			log.Printf("warning: failed to read github-oauth.json: %v (using env vars only)", readErr)
		}
	}

	// Return nil if not configured
	if config.ClientID == "" {
		return nil
	}

	return config
}

// IsConfigured returns true if the OAuth config has at least a client ID
func (c *GitHubOAuthConfig) IsConfigured() bool {
	return c != nil && c.ClientID != ""
}

// DeviceFlowResponse represents the response from GitHub's device code endpoint
type DeviceFlowResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

// TokenResponse represents the response from GitHub's token endpoint
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Scope       string `json:"scope"`
}

// TokenErrorResponse represents an error from the token endpoint
type TokenErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	ErrorURI         string `json:"error_uri"`
	Interval         int    `json:"interval,omitempty"` // for slow_down errors
}

// GitHubUser represents the authenticated user info from GitHub API
type GitHubUser struct {
	Login     string `json:"login"`
	ID        int64  `json:"id"`
	NodeID    string `json:"node_id"`
	AvatarURL string `json:"avatar_url"`
	Name      string `json:"name"`
	Email     string `json:"email"`
}

// DeviceFlow manages GitHub OAuth device flow authentication
type DeviceFlow struct {
	config     *GitHubOAuthConfig
	httpClient *http.Client
	mu         sync.Mutex // guards retryAfter
	retryAfter time.Time
}

// Common device flow errors
var (
	ErrAuthorizationPending = errors.New("authorization_pending")
	ErrSlowDown             = errors.New("slow_down")
	ErrExpiredToken         = errors.New("expired_token")
	ErrAccessDenied         = errors.New("access_denied")
	ErrRateLimited          = errors.New("rate_limited")
	ErrNotConfigured        = errors.New("github oauth not configured")
	ErrInvalidToken         = errors.New("invalid or expired token")
	ErrAuthCancelled        = errors.New("authentication cancelled")
)

// RateLimitError wraps ErrRateLimited with the retry duration.
// Callers can use errors.As to detect this and extract the backoff duration.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("rate_limited: retry after %v", e.RetryAfter)
}

func (e *RateLimitError) Unwrap() error {
	return ErrRateLimited
}

// NewDeviceFlow creates a new DeviceFlow instance with its own HTTP client.
//
// Deprecated: Use NewDeviceFlowWithClient for connection pooling.
func NewDeviceFlow(config *GitHubOAuthConfig) *DeviceFlow {
	return &DeviceFlow{
		config: config,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// NewDeviceFlowWithClient creates a DeviceFlow using a shared HTTP client.
// This enables connection pooling across all GitHub API calls.
func NewDeviceFlowWithClient(config *GitHubOAuthConfig, client *http.Client) *DeviceFlow {
	return &DeviceFlow{
		config:     config,
		httpClient: client,
	}
}

// InitiateDeviceFlow starts the device flow and returns the device code response.
// The context allows cancellation and timeout control.
func (df *DeviceFlow) InitiateDeviceFlow(ctx context.Context) (*DeviceFlowResponse, error) {
	if df.config == nil || df.config.ClientID == "" {
		return nil, ErrNotConfigured
	}

	// Check rate limit
	df.mu.Lock()
	if time.Now().Before(df.retryAfter) {
		wait := time.Until(df.retryAfter)
		df.mu.Unlock()
		return nil, fmt.Errorf("%w: retry after %v", ErrRateLimited, wait)
	}
	df.mu.Unlock()

	// Build request
	data := url.Values{}
	data.Set("client_id", df.config.ClientID)
	data.Set("scope", "read:user")

	req, err := http.NewRequestWithContext(ctx, "POST", "https://github.com/login/device/code", strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "MeshIRCd/"+serverVersion)

	resp, err := df.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // error ignored: best-effort cleanup after successful read

	// Handle rate limiting
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden {
		df.handleRateLimit(resp)
		return nil, ErrRateLimited
	}

	if resp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			// Log internally but don't expose to client
			log.Printf("github: device code request failed with status %d (body unavailable: %v)", resp.StatusCode, readErr)
			return nil, fmt.Errorf("device code request failed with status %d", resp.StatusCode)
		}
		// Log full body server-side for debugging, but don't expose to client
		// (response body may contain tokens, request details, or internal API info)
		log.Printf("github: device code request failed with status %d: %s", resp.StatusCode, string(body))
		return nil, fmt.Errorf("device code request failed with status %d", resp.StatusCode)
	}

	var result DeviceFlowResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	// Validate required fields - GitHub may return {} or unexpected response
	if result.DeviceCode == "" {
		return nil, errors.New("invalid response: missing device_code")
	}
	if result.UserCode == "" {
		return nil, errors.New("invalid response: missing user_code")
	}
	if result.VerificationURI == "" {
		return nil, errors.New("invalid response: missing verification_uri")
	}

	// Default interval if not specified
	if result.Interval == 0 {
		result.Interval = 5
	}

	return &result, nil
}

// PollForToken polls GitHub for the access token using the device code.
// Returns the access token on success, or an error indicating the state.
// Callers should retry on ErrAuthorizationPending, respecting the interval.
// On ErrSlowDown, callers should increase their polling interval.
// The context allows cancellation and timeout control.
func (df *DeviceFlow) PollForToken(ctx context.Context, deviceCode string) (string, error) {
	if df.config == nil || df.config.ClientID == "" {
		return "", ErrNotConfigured
	}

	// Check rate limit
	df.mu.Lock()
	if time.Now().Before(df.retryAfter) {
		wait := time.Until(df.retryAfter)
		df.mu.Unlock()
		return "", fmt.Errorf("%w: retry after %v", ErrRateLimited, wait)
	}
	df.mu.Unlock()

	// Build request
	data := url.Values{}
	data.Set("client_id", df.config.ClientID)
	data.Set("device_code", deviceCode)
	data.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")

	req, err := http.NewRequestWithContext(ctx, "POST", "https://github.com/login/oauth/access_token", strings.NewReader(data.Encode()))
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "MeshIRCd/"+serverVersion)

	resp, err := df.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // error ignored: best-effort cleanup after successful read

	// Handle rate limiting
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden {
		df.handleRateLimit(resp)
		return "", ErrRateLimited
	}

	// Read body for parsing
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response: %w", err)
	}

	// First, check if it's valid JSON at all
	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		// Malformed JSON - surface this clearly
		return "", fmt.Errorf("invalid JSON response from GitHub: %w", err)
	}

	// Try to parse as error first (GitHub returns 200 with error in body)
	var errResp TokenErrorResponse
	if err := json.Unmarshal(body, &errResp); err == nil && errResp.Error != "" {
		switch errResp.Error {
		case "authorization_pending":
			return "", ErrAuthorizationPending
		case "slow_down":
			// Increase backoff if interval specified
			if errResp.Interval > 0 {
				df.mu.Lock()
				df.retryAfter = time.Now().Add(time.Duration(errResp.Interval) * time.Second)
				df.mu.Unlock()
			}
			return "", ErrSlowDown
		case "expired_token":
			return "", ErrExpiredToken
		case "access_denied":
			return "", ErrAccessDenied
		default:
			return "", fmt.Errorf("oauth error: %s - %s", errResp.Error, errResp.ErrorDescription)
		}
	}

	// Parse as success
	var tokenResp TokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("failed to decode token response: %w", err)
	}

	if tokenResp.AccessToken == "" {
		// Check for common field name variations that might indicate API changes
		if errVal, hasErr := raw["err"]; hasErr {
			return "", fmt.Errorf("unexpected error field format in response: %v", errVal)
		}
		return "", errors.New("no access token in response")
	}

	return tokenResp.AccessToken, nil
}

// defaultHTTPClient is a package-level fallback for the deprecated ValidateToken function.
// New code should use GitHubClient.ValidateToken instead.
var defaultHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
	},
}

// ValidateToken validates a GitHub access token and returns the username.
// Returns the GitHub username on success.
// The context allows cancellation and timeout control.
//
// Deprecated: Use GitHubClient.ValidateToken for connection pooling.
func ValidateToken(ctx context.Context, token string) (string, error) {
	return validateTokenWithClient(ctx, defaultHTTPClient, token)
}

// ValidateToken validates a GitHub access token and returns the username.
// Returns the GitHub username on success.
// The context allows cancellation and timeout control.
// This method shares rate limit state with other GitHubClient methods.
func (gc *GitHubClient) ValidateToken(ctx context.Context, token string) (string, error) {
	// Check rate limit before making request
	gc.mu.Lock()
	if time.Now().Before(gc.retryAfter) {
		wait := time.Until(gc.retryAfter)
		gc.mu.Unlock()
		return "", fmt.Errorf("%w: retry after %v", ErrRateLimited, wait)
	}
	gc.mu.Unlock()

	user, err := ValidateTokenWithClient(ctx, gc.client, token)
	if err != nil {
		// Check if it's a rate limit error and update shared state
		var rlErr *RateLimitError
		if errors.As(err, &rlErr) {
			gc.mu.Lock()
			gc.retryAfter = time.Now().Add(rlErr.RetryAfter)
			gc.mu.Unlock()
		}
		return "", err
	}
	if user.Login == "" {
		return "", errors.New("no username in response")
	}
	return user.Login, nil
}

// validateTokenWithClient is the internal implementation of token validation.
// Returns just the username; delegates to ValidateTokenWithClient for the actual HTTP call.
func validateTokenWithClient(ctx context.Context, client *http.Client, token string) (string, error) {
	user, err := ValidateTokenWithClient(ctx, client, token)
	if err != nil {
		return "", err
	}
	if user.Login == "" {
		return "", errors.New("no username in response")
	}
	return user.Login, nil
}

// ValidateTokenWithClient validates a token using a provided HTTP client (for testing).
// The context allows cancellation and timeout control.
func ValidateTokenWithClient(ctx context.Context, client *http.Client, token string) (*GitHubUser, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/user", nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "MeshIRCd/"+serverVersion)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() // error ignored: best-effort cleanup after successful read

	// Handle rate limiting
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden {
		retryAfter := parseRetryAfter(resp)
		if retryAfter <= 0 {
			retryAfter = 60 * time.Second // default backoff
		}
		return nil, &RateLimitError{RetryAfter: retryAfter}
	}

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrInvalidToken
	}

	if resp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			log.Printf("github: token validation failed with status %d (body unavailable: %v)", resp.StatusCode, readErr)
			return nil, fmt.Errorf("token validation failed with status %d", resp.StatusCode)
		}
		// Log full body server-side for debugging, but don't expose to client
		log.Printf("github: token validation failed with status %d: %s", resp.StatusCode, string(body))
		return nil, fmt.Errorf("token validation failed with status %d", resp.StatusCode)
	}

	var user GitHubUser
	if err := json.NewDecoder(resp.Body).Decode(&user); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &user, nil
}

// handleRateLimit processes rate limit responses and sets the retry time
func (df *DeviceFlow) handleRateLimit(resp *http.Response) {
	retryAfter := parseRetryAfter(resp)
	if retryAfter == 0 {
		retryAfter = 60 * time.Second // default backoff
	}

	df.mu.Lock()
	df.retryAfter = time.Now().Add(retryAfter)
	df.mu.Unlock()
}

// parseRetryAfter extracts the Retry-After duration from response headers.
// Returns 0 if no valid header found. Caller should use a default if 0.
// Handles clock skew by returning at least 1 second for valid timestamps in the past.
func parseRetryAfter(resp *http.Response) time.Duration {
	// Try Retry-After header first
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		// Try as seconds
		if secs, err := strconv.Atoi(ra); err == nil {
			return time.Duration(secs) * time.Second
		}
		// Try as HTTP date
		if t, err := http.ParseTime(ra); err == nil {
			d := time.Until(t)
			// Handle clock skew: if duration is negative/zero, use minimum
			if d <= 0 {
				return 1 * time.Second
			}
			return d
		}
	}

	// Try X-RateLimit-Reset header (Unix timestamp)
	if reset := resp.Header.Get("X-RateLimit-Reset"); reset != "" {
		if ts, err := strconv.ParseInt(reset, 10, 64); err == nil {
			d := time.Until(time.Unix(ts, 0))
			// Handle clock skew: if duration is negative/zero, use minimum
			if d <= 0 {
				return 1 * time.Second
			}
			return d
		}
	}

	return 0
}

// PendingDeviceAuth tracks an in-progress device flow authentication.
// Note: The Cancel channel is used by IRCv3Handler's pollGitHubAuth goroutine
// (see ircv3.go) for cleanup when auth is cancelled. The GitHubOAuthManager's
// PollAuth method is synchronous; async cancellation happens at the IRC layer.
type PendingDeviceAuth struct {
	DeviceCode      string
	UserCode        string
	VerificationURI string
	ExpiresAt       time.Time
	Interval        time.Duration
	LastPoll        time.Time
	// Cancel is closed to signal auth cancellation. READ-ONLY for external callers:
	// only receive from this channel to detect cancellation. Do NOT close it directly;
	// use CancelAuth() which handles synchronization via cancelOnce.
	Cancel     chan struct{}
	cancelOnce sync.Once // ensures Cancel is closed exactly once
}

// GitHubOAuthManager manages GitHub OAuth operations for the IRC server
type GitHubOAuthManager struct {
	config       *GitHubOAuthConfig
	githubClient *GitHubClient
	deviceFlow   *DeviceFlow
	pending      map[*Client]*PendingDeviceAuth
	mu           sync.RWMutex   // guards pending
	done         chan struct{}  // closed to stop cleanup goroutine
	stopOnce     sync.Once      // ensures Stop() is safe to call multiple times
	wg           sync.WaitGroup // tracks cleanup goroutine for synchronous shutdown
}

// NewGitHubOAuthManager creates a new OAuth manager with automatic cleanup.
//
// Deprecated: Use NewGitHubOAuthManagerWithClient for connection pooling.
func NewGitHubOAuthManager(config *GitHubOAuthConfig) *GitHubOAuthManager {
	gc := NewGitHubClient(config)
	return NewGitHubOAuthManagerWithClient(gc)
}

// NewGitHubOAuthManagerWithClient creates a new OAuth manager using a shared GitHubClient.
// This enables connection pooling across all GitHub API calls.
func NewGitHubOAuthManagerWithClient(gc *GitHubClient) *GitHubOAuthManager {
	m := &GitHubOAuthManager{
		config:       gc.config,
		githubClient: gc,
		deviceFlow:   NewDeviceFlowWithClient(gc.config, gc.client),
		pending:      make(map[*Client]*PendingDeviceAuth),
		done:         make(chan struct{}),
	}
	// Start background cleanup goroutine to prevent memory leaks from
	// clients that disconnect mid-auth without calling CancelAuth
	m.wg.Add(1)
	go m.cleanupLoop()
	return m
}

// GitHubClient returns the shared GitHub client for token validation.
func (m *GitHubOAuthManager) GitHubClient() *GitHubClient {
	return m.githubClient
}

// cleanupLoop periodically removes expired pending auths
func (m *GitHubOAuthManager) cleanupLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			m.CleanupExpired()
		case <-m.done:
			return
		}
	}
}

// Stop stops the cleanup goroutine and waits for it to exit.
// Safe to call multiple times.
func (m *GitHubOAuthManager) Stop() {
	m.stopOnce.Do(func() {
		close(m.done)
	})
	m.wg.Wait()
}

// IsConfigured returns true if GitHub OAuth is configured
func (m *GitHubOAuthManager) IsConfigured() bool {
	return m != nil && m.config.IsConfigured()
}

// StartAuth initiates device flow auth for a client.
// The context allows cancellation and timeout control.
func (m *GitHubOAuthManager) StartAuth(ctx context.Context, c *Client) (*PendingDeviceAuth, error) {
	resp, err := m.deviceFlow.InitiateDeviceFlow(ctx)
	if err != nil {
		return nil, err
	}

	pending := &PendingDeviceAuth{
		DeviceCode:      resp.DeviceCode,
		UserCode:        resp.UserCode,
		VerificationURI: resp.VerificationURI,
		ExpiresAt:       time.Now().Add(time.Duration(resp.ExpiresIn) * time.Second),
		Interval:        time.Duration(resp.Interval) * time.Second,
		Cancel:          make(chan struct{}),
	}

	m.mu.Lock()
	m.pending[c] = pending
	m.mu.Unlock()

	return pending, nil
}

// PollAuth polls for token completion for a client.
// The context allows cancellation and timeout control.
// Callers must call CancelAuth on terminal errors (except success, which cleans up automatically).
func (m *GitHubOAuthManager) PollAuth(ctx context.Context, c *Client) (string, error) {
	m.mu.RLock()
	pending := m.pending[c]
	if pending == nil {
		m.mu.RUnlock()
		return "", errors.New("no pending auth")
	}
	// Capture fields we need while holding lock to avoid data race
	expiresAt := pending.ExpiresAt
	lastPoll := pending.LastPoll
	interval := pending.Interval
	deviceCode := pending.DeviceCode
	m.mu.RUnlock()

	if time.Now().After(expiresAt) {
		m.CancelAuth(c)
		return "", ErrExpiredToken
	}

	// Enforce polling interval
	if time.Since(lastPoll) < interval {
		return "", ErrAuthorizationPending
	}

	token, err := m.deviceFlow.PollForToken(ctx, deviceCode)

	// Update pending state under write lock to avoid data race on Interval and LastPoll
	m.mu.Lock()
	if p := m.pending[c]; p != nil {
		p.LastPoll = time.Now()
		if errors.Is(err, ErrSlowDown) {
			p.Interval += 5 * time.Second
		}
	}
	m.mu.Unlock()

	if errors.Is(err, ErrSlowDown) {
		return "", err
	}

	if err == nil {
		// Success - clean up
		m.CancelAuth(c)
	} else if !errors.Is(err, ErrAuthorizationPending) {
		// Terminal error (not pending) - clean up to prevent orphaned auth
		m.CancelAuth(c)
	}

	return token, err
}

// CancelAuth cancels pending auth for a client
func (m *GitHubOAuthManager) CancelAuth(c *Client) {
	m.mu.Lock()
	if pending := m.pending[c]; pending != nil && pending.Cancel != nil {
		// Use sync.Once to prevent double-close panic when both CancelAuth
		// and CleanupExpired race to close the same channel
		pending.cancelOnce.Do(func() {
			close(pending.Cancel)
		})
	}
	delete(m.pending, c)
	m.mu.Unlock()
}

// GetPending returns the pending auth for a client, if any.
// Returns a copy to prevent data races with concurrent modifications.
func (m *GitHubOAuthManager) GetPending(c *Client) *PendingDeviceAuth {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p := m.pending[c]
	if p == nil {
		return nil
	}
	// Return a copy to prevent data races
	return &PendingDeviceAuth{
		DeviceCode:      p.DeviceCode,
		UserCode:        p.UserCode,
		VerificationURI: p.VerificationURI,
		ExpiresAt:       p.ExpiresAt,
		Interval:        p.Interval,
		LastPoll:        p.LastPoll,
		Cancel:          p.Cancel, // shared channel is intentional for cancellation
	}
}

// CleanupExpired removes expired pending auths
func (m *GitHubOAuthManager) CleanupExpired() {
	now := time.Now()
	m.mu.Lock()
	for c, pending := range m.pending {
		if now.After(pending.ExpiresAt) {
			// Close cancel channel to notify any polling goroutines.
			// Use sync.Once to prevent double-close panic when both CancelAuth
			// and CleanupExpired race to close the same channel
			if pending.Cancel != nil {
				pending.cancelOnce.Do(func() {
					close(pending.Cancel)
				})
			}
			delete(m.pending, c)
		}
	}
	m.mu.Unlock()
}

// PollForCompletion polls for device flow completion until success, cancellation, or error.
// On success, returns the validated GitHub username.
// The ctx should have a deadline for the overall session timeout.
// The cancel channel signals when auth is cancelled (e.g., client disconnect).
// This is the shared implementation used by both SASL GITHUB and IDENTITY CHALLENGE.
func (m *GitHubOAuthManager) PollForCompletion(
	ctx context.Context,
	c *Client,
	cancel <-chan struct{},
	interval time.Duration,
) (string, error) {
	if interval <= 0 {
		interval = 5 * time.Second
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()

		case <-cancel:
			return "", ErrAuthCancelled

		case <-ticker.C:
			// Use per-request timeout to prevent individual HTTP calls from hanging
			pollCtx, pollCancel := context.WithTimeout(ctx, 30*time.Second)
			token, err := m.PollAuth(pollCtx, c)
			pollCancel()

			if errors.Is(err, ErrAuthorizationPending) {
				continue // Still waiting for user
			}
			if errors.Is(err, ErrSlowDown) {
				// GitHub wants us to slow down - use actual interval from pending auth
				newInterval := 10 * time.Second // default fallback
				if p := m.GetPending(c); p != nil {
					newInterval = p.Interval
				}
				ticker.Reset(newInterval)
				continue
			}
			if err != nil {
				// Terminal error (ErrExpiredToken, ErrAccessDenied, or other)
				return "", err
			}

			// Success - validate token
			validateCtx, validateCancel := context.WithTimeout(ctx, 30*time.Second)
			username, err := m.githubClient.ValidateToken(validateCtx, token)
			validateCancel()
			if err != nil {
				return "", fmt.Errorf("token validation failed: %w", err)
			}

			return username, nil
		}
	}
}

// SaveConfig writes the OAuth config to a JSON file
func SaveGitHubOAuthConfig(config *GitHubOAuthConfig, dataDir string) error {
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	configPath := filepath.Join(dataDir, "github-oauth.json")
	if err := os.WriteFile(configPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write config: %w", err)
	}

	return nil
}
