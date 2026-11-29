package cfapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	consumerBase    = "https://api.cloudflareclient.com"
	consumerVersion = "v0a5641"
	consumerUA      = "1.1.1.1/6.38.9-5641 (Android 16.0.0)"
	consumerCV      = "a-6.38.9-5641"

	defaultZTBase = "https://api.devices.cloudflare.com"
)

// Client is a Cloudflare device API client.
type Client struct {
	consumer *http.Client // Android TLS fingerprint
	plain    *http.Client // standard TLS (Zero Trust, Access)

	ztBase    string
	accessURL func(team string) string
}

// New returns a ready Client.
func New() *Client {
	return &Client{
		consumer:  &http.Client{Transport: newAndroidTransport(), Timeout: 45 * time.Second},
		plain:     newPlainClient(nil),
		ztBase:    defaultZTBase,
		accessURL: func(team string) string { return "https://" + team + ".cloudflareaccess.com/warp" },
	}
}

// NewZeroTrustTest returns a client whose Zero Trust and Access endpoints
// point at base (an httptest server); hc supplies its TLS trust.
func NewZeroTrustTest(base string, hc *http.Client) *Client {
	c := New()
	c.plain = newPlainClient(hc.Transport)
	c.ztBase = base
	c.accessURL = func(string) string { return base + "/warp" }
	return c
}

func newPlainClient(rt http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: rt,
		Timeout:   45 * time.Second,
		// The Access /warp endpoint redirects to com.cloudflare.warp://;
		// we need the Location header, not the redirect.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// RegisterRequest is the body of POST /reg.
type RegisterRequest struct {
	Key        string `json:"key"`
	InstallID  string `json:"install_id"`
	FCMToken   string `json:"fcm_token"`
	TOS        string `json:"tos"`
	Model      string `json:"model"`
	Serial     string `json:"serial_number"`
	OSVersion  string `json:"os_version"`
	KeyType    string `json:"key_type"`
	TunnelType string `json:"tunnel_type"`
	Locale     string `json:"locale"`
}

// ---------------------------------------------------------------- consumer

// RegisterConsumer creates a consumer (free) WARP registration.
func (c *Client) RegisterConsumer(ctx context.Context, publicKey string) (*Device, error) {
	body := RegisterRequest{
		Key:        publicKey,
		TOS:        time.Now().UTC().Format(time.RFC3339Nano),
		Model:      "warpsocks",
		OSVersion:  "16.0.0",
		KeyType:    "curve25519",
		TunnelType: "wireguard",
		Locale:     "en_US",
	}
	b, err := c.consumerDo(ctx, http.MethodPost, "/reg", "", body)
	if err != nil {
		return nil, err
	}
	return decodeDevice(b)
}

// GetConsumer fetches the current registration (config may change).
func (c *Client) GetConsumer(ctx context.Context, id, token string) (*Device, error) {
	b, err := c.consumerDo(ctx, http.MethodGet, "/reg/"+url.PathEscape(id), token, nil)
	if err != nil {
		return nil, err
	}
	return decodeDevice(b)
}

// SetLicense binds a WARP+ license key to the registration's account.
func (c *Client) SetLicense(ctx context.Context, id, token, license string) (*Account, error) {
	b, err := c.consumerDo(ctx, http.MethodPut, "/reg/"+url.PathEscape(id)+"/account", token,
		map[string]string{"license": license})
	if err != nil {
		return nil, err
	}
	var a Account
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("decode account: %w", err)
	}
	return &a, nil
}

// GetConsumerAccount fetches account details (WARP+ status, quota).
func (c *Client) GetConsumerAccount(ctx context.Context, id, token string) (*Account, error) {
	b, err := c.consumerDo(ctx, http.MethodGet, "/reg/"+url.PathEscape(id)+"/account", token, nil)
	if err != nil {
		return nil, err
	}
	var a Account
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("decode account: %w", err)
	}
	return &a, nil
}

// DeleteConsumer removes the registration.
func (c *Client) DeleteConsumer(ctx context.Context, id, token string) error {
	_, err := c.consumerDo(ctx, http.MethodDelete, "/reg/"+url.PathEscape(id), token, nil)
	return err
}

func (c *Client) consumerDo(ctx context.Context, method, path, token string, body any) ([]byte, error) {
	h := http.Header{}
	h.Set("User-Agent", consumerUA)
	h.Set("CF-Client-Version", consumerCV)
	h.Set("Connection", "Keep-Alive")
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	return do(ctx, c.consumer, method, consumerBase+"/"+consumerVersion+path, h, body)
}

// --------------------------------------------------------------- zero trust

// FetchAccessJWT exchanges a service token for a short-lived (≈60 s)
// Access JWT, as warp-svc does with auth_client_id/secret in mdm.xml.
func (c *Client) FetchAccessJWT(ctx context.Context, team, clientID, clientSecret string) (string, error) {
	u := c.accessURL(team)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("CF-Access-Client-Id", clientID)
	req.Header.Set("CF-Access-Client-Secret", clientSecret)
	resp, err := c.plain.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		if resp.StatusCode == http.StatusForbidden {
			return "", fmt.Errorf("access rejected the service token (HTTP 403): check ZT_CLIENT_ID/SECRET and that a device enrollment rule with the Service Auth action includes it")
		}
		return "", fmt.Errorf("access /warp: unexpected HTTP %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	loc := resp.Header.Get("Location")
	tok, err := tokenFromWarpURL(loc)
	if err != nil {
		return "", fmt.Errorf("access /warp redirect %q: %w", truncate(loc, 120), err)
	}
	return tok, nil
}

func tokenFromWarpURL(loc string) (string, error) {
	u, err := url.Parse(loc)
	if err != nil {
		return "", err
	}
	tok := u.Query().Get("token")
	if tok == "" {
		return "", errors.New("no token in redirect")
	}
	return tok, nil
}

// JWTAccountID extracts the account_id claim (account tag) from an Access JWT.
func JWTAccountID(jwt string) (string, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decode JWT payload: %w", err)
	}
	var claims struct {
		AccountID string `json:"account_id"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("decode JWT claims: %w", err)
	}
	if claims.AccountID == "" {
		return "", errors.New("JWT has no account_id claim")
	}
	return claims.AccountID, nil
}

// ZTRegisterRequest is the body of the Zero Trust POST /v0/reg. It must not
// contain key_type/tunnel_type (tunnel_key_data), or the API answers 2004.
type ZTRegisterRequest struct {
	Type      string `json:"type"`
	Key       string `json:"key"`
	Name      string `json:"name,omitempty"`
	Model     string `json:"model,omitempty"`
	OSVersion string `json:"os_version,omitempty"`
	TOS       string `json:"tos,omitempty"`
}

// RegisterZeroTrust enrolls a device in a Zero Trust organization.
func (c *Client) RegisterZeroTrust(ctx context.Context, jwt string, req ZTRegisterRequest) (*Device, error) {
	h := http.Header{}
	h.Set("Cf-Access-Jwt-Assertion", jwt)
	b, err := do(ctx, c.plain, http.MethodPost, c.ztBase+"/v0/reg", h, req)
	if err != nil {
		return nil, err
	}
	return decodeDevice(b)
}

// GetZeroTrust fetches a Zero Trust registration.
func (c *Client) GetZeroTrust(ctx context.Context, accountID, id, token string) (*Device, error) {
	b, err := do(ctx, c.plain, http.MethodGet, c.ztRegURL(accountID, id), bearer(token), nil)
	if err != nil {
		return nil, err
	}
	return decodeDevice(b)
}

// DeleteZeroTrust removes a Zero Trust registration.
func (c *Client) DeleteZeroTrust(ctx context.Context, accountID, id, token string) error {
	_, err := do(ctx, c.plain, http.MethodDelete, c.ztRegURL(accountID, id), bearer(token), nil)
	return err
}

func (c *Client) ztRegURL(accountID, id string) string {
	return c.ztBase + "/v1/accounts/" + url.PathEscape(accountID) + "/reg/" + url.PathEscape(id)
}

func bearer(token string) http.Header {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+token)
	return h
}

// ------------------------------------------------------------------ common

func do(ctx context.Context, hc *http.Client, method, u string, h http.Header, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	for k, v := range h {
		req.Header[k] = v
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, newAPIError(resp.StatusCode, b)
	}
	return b, nil
}
