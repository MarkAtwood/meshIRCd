package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// OIDCConfig holds OIDC provider configuration
type OIDCConfig struct {
	Issuer       string // e.g., https://login.microsoftonline.com/tenant/v2.0
	ClientID     string
	ClientSecret string // optional for public clients
	Scopes       string // default: "openid profile email"
}

// OIDCProvider handles OIDC authentication
type OIDCProvider struct {
	config     OIDCConfig
	httpClient *http.Client

	// Discovered endpoints
	mu                      sync.RWMutex
	deviceAuthorizationURL  string
	tokenURL                string
	userinfoURL             string
	discovered              bool
}

// OIDCDeviceResponse is returned from device authorization endpoint
type OIDCDeviceResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// OIDCTokenResponse is returned from token endpoint
type OIDCTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

// OIDCUserInfo represents user identity from OIDC
type OIDCUserInfo struct {
	Sub               string `json:"sub"`
	Name              string `json:"name"`
	PreferredUsername string `json:"preferred_username"`
	Email             string `json:"email"`
	EmailVerified     bool   `json:"email_verified"`
}

// NewOIDCProvider creates a new OIDC provider
func NewOIDCProvider(cfg OIDCConfig) *OIDCProvider {
	if cfg.Scopes == "" {
		cfg.Scopes = "openid profile email"
	}
	return &OIDCProvider{
		config:     cfg,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// discover fetches OIDC configuration from .well-known
func (p *OIDCProvider) discover(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.discovered {
		return nil
	}

	wellKnown := strings.TrimSuffix(p.config.Issuer, "/") + "/.well-known/openid-configuration"

	req, err := http.NewRequestWithContext(ctx, "GET", wellKnown, nil)
	if err != nil {
		return err
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch OIDC config: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return fmt.Errorf("OIDC config returned %d", resp.StatusCode)
	}

	var config struct {
		DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint"`
		TokenEndpoint               string `json:"token_endpoint"`
		UserinfoEndpoint            string `json:"userinfo_endpoint"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&config); err != nil {
		return fmt.Errorf("parse OIDC config: %w", err)
	}

	if config.DeviceAuthorizationEndpoint == "" {
		return fmt.Errorf("OIDC provider does not support device flow")
	}

	p.deviceAuthorizationURL = config.DeviceAuthorizationEndpoint
	p.tokenURL = config.TokenEndpoint
	p.userinfoURL = config.UserinfoEndpoint
	p.discovered = true

	return nil
}

// StartDeviceFlow initiates device authorization
func (p *OIDCProvider) StartDeviceFlow(ctx context.Context) (*OIDCDeviceResponse, error) {
	if err := p.discover(ctx); err != nil {
		return nil, err
	}

	data := url.Values{
		"client_id": {p.config.ClientID},
		"scope":     {p.config.Scopes},
	}

	req, err := http.NewRequestWithContext(ctx, "POST", p.deviceAuthorizationURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("device auth request: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("device auth failed: %s", string(body))
	}

	var deviceResp OIDCDeviceResponse
	if err := json.Unmarshal(body, &deviceResp); err != nil {
		return nil, fmt.Errorf("parse device response: %w", err)
	}

	if deviceResp.Interval == 0 {
		deviceResp.Interval = 5
	}

	return &deviceResp, nil
}

// PollForToken polls the token endpoint until auth completes or expires
func (p *OIDCProvider) PollForToken(ctx context.Context, deviceCode string, interval int) (*OIDCTokenResponse, error) {
	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	data := url.Values{
		"client_id":   {p.config.ClientID},
		"device_code": {deviceCode},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
	}
	if p.config.ClientSecret != "" {
		data.Set("client_secret", p.config.ClientSecret)
	}

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			req, err := http.NewRequestWithContext(ctx, "POST", p.tokenURL, strings.NewReader(data.Encode()))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			resp, err := p.httpClient.Do(req)
			if err != nil {
				continue // retry on network error
			}

			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()

			var tokenResp OIDCTokenResponse
			if err := json.Unmarshal(body, &tokenResp); err != nil {
				continue
			}

			switch tokenResp.Error {
			case "":
				return &tokenResp, nil
			case "authorization_pending":
				continue
			case "slow_down":
				interval++
				ticker.Reset(time.Duration(interval) * time.Second)
				continue
			case "expired_token":
				return nil, fmt.Errorf("device code expired")
			case "access_denied":
				return nil, fmt.Errorf("access denied")
			default:
				return nil, fmt.Errorf("OIDC error: %s - %s", tokenResp.Error, tokenResp.ErrorDesc)
			}
		}
	}
}

// GetUserInfo fetches user info from ID token or userinfo endpoint
func (p *OIDCProvider) GetUserInfo(ctx context.Context, tokenResp *OIDCTokenResponse) (*OIDCUserInfo, error) {
	// Try to extract from ID token first (avoids extra request)
	if tokenResp.IDToken != "" {
		if userInfo, err := parseIDToken(tokenResp.IDToken); err == nil {
			return userInfo, nil
		}
	}

	// Fall back to userinfo endpoint
	if p.userinfoURL == "" {
		return nil, fmt.Errorf("no userinfo available")
	}

	req, err := http.NewRequestWithContext(ctx, "GET", p.userinfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("userinfo request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("userinfo returned %d", resp.StatusCode)
	}

	var userInfo OIDCUserInfo
	if err := json.NewDecoder(resp.Body).Decode(&userInfo); err != nil {
		return nil, fmt.Errorf("parse userinfo: %w", err)
	}

	return &userInfo, nil
}

// parseIDToken extracts claims from JWT ID token (without verification)
// Verification is left to the IdP - we trust the token endpoint response
func parseIDToken(idToken string) (*OIDCUserInfo, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT format")
	}

	// Decode payload (second part)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT payload: %w", err)
	}

	var claims struct {
		Sub               string `json:"sub"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
		Email             string `json:"email"`
		EmailVerified     bool   `json:"email_verified"`
		// Azure AD uses different claim names
		UPN string `json:"upn"` // Azure AD
	}

	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("parse JWT claims: %w", err)
	}

	userInfo := &OIDCUserInfo{
		Sub:               claims.Sub,
		Name:              claims.Name,
		PreferredUsername: claims.PreferredUsername,
		Email:             claims.Email,
		EmailVerified:     claims.EmailVerified,
	}

	// Azure AD fallback
	if userInfo.PreferredUsername == "" && claims.UPN != "" {
		userInfo.PreferredUsername = claims.UPN
	}

	return userInfo, nil
}

// GetNick returns a suitable IRC nick from user info
func (u *OIDCUserInfo) GetNick() string {
	// Prefer username, fall back to email prefix, then sub
	if u.PreferredUsername != "" {
		return sanitizeNick(u.PreferredUsername)
	}
	if u.Email != "" {
		if idx := strings.Index(u.Email, "@"); idx > 0 {
			return sanitizeNick(u.Email[:idx])
		}
	}
	if u.Sub != "" {
		return sanitizeNick(u.Sub)
	}
	return "oidc_user"
}

// sanitizeNick removes invalid IRC nick characters
func sanitizeNick(s string) string {
	// Take first 20 chars, replace invalid chars
	if len(s) > 20 {
		s = s[:20]
	}
	var result strings.Builder
	for i, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9' && i > 0) || r == '_' || r == '-' {
			result.WriteRune(r)
		} else if r == '@' || r == '.' || r == ' ' {
			result.WriteRune('_')
		}
	}
	if result.Len() == 0 {
		return "user"
	}
	// Ensure doesn't start with digit
	nick := result.String()
	if nick[0] >= '0' && nick[0] <= '9' {
		nick = "_" + nick
	}
	return nick
}

// Global OIDC provider instance
var oidcProvider *OIDCProvider

// SetOIDCProvider configures the global OIDC provider
func SetOIDCProvider(cfg OIDCConfig) {
	if cfg.Issuer == "" || cfg.ClientID == "" {
		return
	}
	oidcProvider = NewOIDCProvider(cfg)
	log.Printf("OIDC provider configured: %s", cfg.Issuer)
}

// OIDCEnabled returns true if OIDC is configured
func OIDCEnabled() bool {
	return oidcProvider != nil
}
