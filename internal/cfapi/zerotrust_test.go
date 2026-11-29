package cfapi_test

import (
	"context"
	"strings"
	"testing"

	"github.com/DejavuMoe/warpsocks/internal/cfapi"
	"github.com/DejavuMoe/warpsocks/internal/cfapi/cfapitest"
)

func TestFetchAccessJWT(t *testing.T) {
	z := cfapitest.NewZeroTrust(t)
	c := z.Client()
	ctx := context.Background()

	jwt, err := c.FetchAccessJWT(ctx, "team", cfapitest.ClientID, cfapitest.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if acct, err := cfapi.JWTAccountID(jwt); err != nil || acct != cfapitest.AccountID {
		t.Fatalf("account = %q, %v", acct, err)
	}

	_, err = c.FetchAccessJWT(ctx, "team", cfapitest.ClientID, "wrong")
	if err == nil || !strings.Contains(err.Error(), "Service Auth") {
		t.Fatalf("bad secret: err = %v, want a hint about the Service Auth rule", err)
	}
}

func TestZeroTrustRegistrationLifecycle(t *testing.T) {
	z := cfapitest.NewZeroTrust(t)
	c := z.Client()
	ctx := context.Background()

	dev, err := c.RegisterZeroTrust(ctx, cfapitest.JWT(), cfapi.ZTRegisterRequest{Type: "linux", Key: "pub"})
	if err != nil {
		t.Fatal(err)
	}
	if dev.Token == "" || dev.Account.AccountType != "team" || dev.Config.Validate() != nil {
		t.Fatalf("unexpected device %+v", dev)
	}
	if _, err := c.GetZeroTrust(ctx, cfapitest.AccountID, dev.ID, dev.Token); err != nil {
		t.Fatalf("get: %v", err)
	}
	if err := c.DeleteZeroTrust(ctx, cfapitest.AccountID, dev.ID, dev.Token); err != nil {
		t.Fatalf("delete: %v", err)
	}
	_, err = c.GetZeroTrust(ctx, cfapitest.AccountID, dev.ID, dev.Token)
	if !cfapi.IsUnauthorized(err) {
		t.Fatalf("get after delete: err = %v, want unauthorized", err)
	}
}

// The registration body must not carry key_type/tunnel_type, which the
// Zero Trust API rejects with 2004.
func TestZeroTrustRegisterRequestHasNoTunnelKeyData(t *testing.T) {
	z := cfapitest.NewZeroTrust(t)
	if _, err := z.Client().RegisterZeroTrust(context.Background(), cfapitest.JWT(),
		cfapi.ZTRegisterRequest{Type: "linux", Key: "pub", Name: "n", Model: "m"}); err != nil {
		t.Fatalf("register rejected: %v", err)
	}
}
