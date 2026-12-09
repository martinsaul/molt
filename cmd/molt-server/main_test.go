package main

import (
	"strings"
	"testing"
)

func TestJWTVerifierEnv(t *testing.T) {
	cases := map[string]struct {
		env                 map[string]string
		jwks, iss, aud, err string
	}{
		"generic": {env: map[string]string{"MOLT_JWT_JWKS_URL": "https://idp/jwks", "MOLT_JWT_ISSUER": "idp", "MOLT_JWT_AUDIENCE": "upd"},
			jwks: "https://idp/jwks", iss: "idp", aud: "upd"},
		"generic default aud": {env: map[string]string{"MOLT_JWT_JWKS_URL": "https://idp/jwks", "MOLT_JWT_ISSUER": "idp"},
			jwks: "https://idp/jwks", iss: "idp", aud: "molt"},
		"generic needs issuer": {env: map[string]string{"MOLT_JWT_JWKS_URL": "https://idp/jwks"}, err: "MOLT_JWT_ISSUER"},
		"none":                 {env: map[string]string{}, err: "MOLT_JWT_JWKS_URL"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			for _, k := range []string{"MOLT_JWT_JWKS_URL", "MOLT_JWT_ISSUER", "MOLT_JWT_AUDIENCE"} {
				t.Setenv(k, c.env[k])
			}
			v, err := jwtVerifier()
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("err = %v, want mention of %s", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if v.JWKSURL != c.jwks || v.Issuer != c.iss || v.Audience != c.aud {
				t.Fatalf("got %s %s %s", v.JWKSURL, v.Issuer, v.Audience)
			}
		})
	}
}
