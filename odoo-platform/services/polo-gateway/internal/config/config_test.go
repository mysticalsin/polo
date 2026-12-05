package config

import (
	"strings"
	"testing"
)

func mapLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestConfigFailClosedProductionSEC02(t *testing.T) {
	validSecret := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	validNPS := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	validAppSecret := "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
	validTrackSecret := "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"

	cases := []struct {
		name      string
		env       map[string]string
		wantErr   bool
		errSubstr string
	}{
		{
			name: "production missing all secrets and redis refuses boot",
			env: map[string]string{
				"POLO_ENV": "production",
			},
			wantErr:   true,
			errSubstr: "POLO_S2S_SECRET",
		},
		{
			name: "production with change-me-in-production NPS_TOKEN_SECRET refuses boot",
			env: map[string]string{
				"POLO_ENV":              "production",
				"POLO_S2S_SECRET":       validSecret,
				"NPS_TOKEN_SECRET":      "change-me-in-production",
				"APP_SECRET":            validAppSecret,
				"EMAIL_TRACKING_SECRET": validTrackSecret,
				"REDIS_URL":             "redis://:pass@redis:6379/0",
			},
			wantErr:   true,
			errSubstr: "NPS_TOKEN_SECRET",
		},
		{
			name: "production with all-zero hex POLO_S2S_SECRET refuses boot",
			env: map[string]string{
				"POLO_ENV":              "production",
				"POLO_S2S_SECRET":       strings.Repeat("0", 64),
				"NPS_TOKEN_SECRET":      validNPS,
				"APP_SECRET":            validAppSecret,
				"EMAIL_TRACKING_SECRET": validTrackSecret,
				"REDIS_URL":             "redis://:pass@redis:6379/0",
			},
			wantErr:   true,
			errSubstr: "POLO_S2S_SECRET",
		},
		{
			name: "production missing REDIS_URL refuses boot",
			env: map[string]string{
				"POLO_ENV":              "production",
				"POLO_S2S_SECRET":       validSecret,
				"NPS_TOKEN_SECRET":      validNPS,
				"APP_SECRET":            validAppSecret,
				"EMAIL_TRACKING_SECRET": validTrackSecret,
			},
			wantErr:   true,
			errSubstr: "REDIS_URL",
		},
		{
			name: "production with all-zero APP_SECRET refuses boot",
			env: map[string]string{
				"POLO_ENV":              "production",
				"POLO_S2S_SECRET":       validSecret,
				"NPS_TOKEN_SECRET":      validNPS,
				"APP_SECRET":            strings.Repeat("0", 64),
				"EMAIL_TRACKING_SECRET": validTrackSecret,
				"REDIS_URL":             "redis://:pass@redis:6379/0",
			},
			wantErr:   true,
			errSubstr: "APP_SECRET",
		},
		{
			name: "production with empty APP_SECRET refuses boot (fail-closed)",
			env: map[string]string{
				"POLO_ENV":              "production",
				"POLO_S2S_SECRET":       validSecret,
				"NPS_TOKEN_SECRET":      validNPS,
				"EMAIL_TRACKING_SECRET": validTrackSecret,
				"REDIS_URL":             "redis://:pass@redis:6379/0",
			},
			wantErr:   true,
			errSubstr: "APP_SECRET",
		},
		{
			name: "production with empty EMAIL_TRACKING_SECRET refuses boot (fail-closed)",
			env: map[string]string{
				"POLO_ENV":         "production",
				"POLO_S2S_SECRET":  validSecret,
				"NPS_TOKEN_SECRET": validNPS,
				"APP_SECRET":       validAppSecret,
				"REDIS_URL":        "redis://:pass@redis:6379/0",
			},
			wantErr:   true,
			errSubstr: "EMAIL_TRACKING_SECRET",
		},
		{
			name: "production demo mode alongside Clerk refuses boot",
			env: map[string]string{
				"POLO_ENV":              "production",
				"POLO_S2S_SECRET":       validSecret,
				"NPS_TOKEN_SECRET":      validNPS,
				"APP_SECRET":            validAppSecret,
				"EMAIL_TRACKING_SECRET": validTrackSecret,
				"REDIS_URL":             "redis://:pass@redis:6379/0",
				"DEMO_MODE":             "true",
				"DEMO_SESSION_SECRET":   validSecret,
				"CLERK_JWKS_URL":        "https://clerk.example.com/.well-known/jwks.json",
			},
			wantErr:   true,
			errSubstr: "DEMO_MODE",
		},
		{
			name: "production with strong secrets and redis succeeds",
			env: map[string]string{
				"POLO_ENV":              "production",
				"POLO_S2S_SECRET":       validSecret,
				"NPS_TOKEN_SECRET":      validNPS,
				"APP_SECRET":            validAppSecret,
				"EMAIL_TRACKING_SECRET": validTrackSecret,
				"REDIS_URL":             "redis://:strongpass@redis:6379/0",
			},
			wantErr: false,
		},
		{
			name: "development rejects explicit change-me-in-production placeholder",
			env: map[string]string{
				"POLO_ENV":         "development",
				"NPS_TOKEN_SECRET": "change-me-in-production",
			},
			wantErr:   true,
			errSubstr: "NPS_TOKEN_SECRET",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadFromLookup(mapLookup(tc.env))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.errSubstr)
				}
				if tc.errSubstr != "" && !strings.Contains(err.Error(), tc.errSubstr) {
					t.Fatalf("expected error containing %q, got %v", tc.errSubstr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.DocuSignAuthHost != "account.docusign.com" {
				t.Fatalf("expected production DocuSign host account.docusign.com, got %q", cfg.DocuSignAuthHost)
			}
		})
	}
}
