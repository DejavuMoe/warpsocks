// Package cfapitest provides an in-memory fake of the Cloudflare Zero Trust
// device registration and Access endpoints for tests.
package cfapitest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/DejavuMoe/warpsocks/internal/cfapi"
)

const (
	ClientID  = "0123456789abcdef.access"
	Secret    = "secret"
	AccountID = "acct0123"
)

// ZeroTrust is a fake Zero Trust API.
type ZeroTrust struct {
	Server *httptest.Server

	mu       sync.Mutex
	devices  map[string]string // id -> token
	next     int
	Requests []string // "METHOD path", in order
}

// NewZeroTrust starts a fake server closed at test cleanup.
func NewZeroTrust(t *testing.T) *ZeroTrust {
	z := &ZeroTrust{devices: map[string]string{}}
	z.Server = httptest.NewTLSServer(http.HandlerFunc(z.serve))
	t.Cleanup(z.Server.Close)
	return z
}

// Client returns a cfapi client talking to the fake.
func (z *ZeroTrust) Client() *cfapi.Client {
	return cfapi.NewZeroTrustTest(z.Server.URL, z.Server.Client())
}

// Delete removes a device as if an admin deleted it in the dashboard.
func (z *ZeroTrust) Delete(id string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	delete(z.devices, id)
}

// Registrations returns how many devices were enrolled.
func (z *ZeroTrust) Registrations() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.next
}

// JWT returns an unsigned token carrying the account_id claim.
func JWT() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(`{"account_id":"`+AccountID+`"}`)) + ".sig"
}

func (z *ZeroTrust) serve(w http.ResponseWriter, r *http.Request) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.Requests = append(z.Requests, r.Method+" "+r.URL.Path)

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/warp":
		if r.Header.Get("CF-Access-Client-Id") != ClientID || r.Header.Get("CF-Access-Client-Secret") != Secret {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Location", "com.cloudflare.warp://team.cloudflareaccess.com/auth?token="+JWT())
		w.WriteHeader(http.StatusFound)

	case r.Method == http.MethodPost && r.URL.Path == "/v0/reg":
		if r.Header.Get("Cf-Access-Jwt-Assertion") != JWT() {
			apiError(w, http.StatusForbidden, 1000, "missing jwt")
			return
		}
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil || body["key"] == nil {
			apiError(w, http.StatusBadRequest, 3006, "missing key field")
			return
		}
		if _, ok := body["key_type"]; ok {
			apiError(w, http.StatusBadRequest, 2004, "bad device request")
			return
		}
		z.next++
		id, tok := fmt.Sprintf("t.%d", z.next), fmt.Sprintf("tok%d", z.next)
		z.devices[id] = tok
		ok(w, device(id, tok, z.next))

	case strings.HasPrefix(r.URL.Path, "/v1/accounts/"+AccountID+"/reg/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/accounts/"+AccountID+"/reg/")
		tok, exists := z.devices[id]
		if !exists || r.Header.Get("Authorization") != "Bearer "+tok {
			apiError(w, http.StatusUnauthorized, 2016, "unauthorized")
			return
		}
		switch r.Method {
		case http.MethodGet:
			n := 0
			_, _ = fmt.Sscanf(id, "t.%d", &n)
			ok(w, device(id, "", n))
		case http.MethodDelete:
			delete(z.devices, id)
			w.WriteHeader(http.StatusNoContent)
		}

	default:
		http.NotFound(w, r)
	}
}

func device(id, token string, n int) map[string]any {
	return map[string]any{
		"id": id, "token": token,
		"account": map[string]any{"id": AccountID, "account_type": "team", "organization": "team"},
		"config": map[string]any{
			"client_id": "AAEC",
			"interface": map[string]any{"addresses": map[string]any{
				"v4": fmt.Sprintf("100.96.0.%d", n), "v6": fmt.Sprintf("2606:4700:cf1:1000::%d", n),
			}},
			"peers": []any{map[string]any{
				"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
				"endpoint":   map[string]any{"v4": "162.159.193.5:0", "v6": "[2606:4700:100::a29f:c105]:0", "ports": []int{2408, 500}},
			}},
		},
		"policy": map[string]any{"tunnel_protocol": "wireguard"},
	}
}

func ok(w http.ResponseWriter, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"result": result, "success": true, "errors": []any{}, "messages": []any{}})
}

func apiError(w http.ResponseWriter, status, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"result": nil, "success": false,
		"errors": []any{map[string]any{"code": code, "message": msg}}, "messages": []any{},
	})
}
