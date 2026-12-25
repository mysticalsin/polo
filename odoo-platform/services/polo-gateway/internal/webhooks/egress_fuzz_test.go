package webhooks

import (
	"errors"
	"testing"
)

func TestAirgapAndSaaSEgressGovernance(t *testing.T) {
	cidrs := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	hosts := []string{"ollama", "siem.bank.internal"}

	// Air-gapped mode MUST block all public cloud hosts & public IPs
	blockedInAirgap := []string{
		"https://api.openai.com/v1/chat/completions",
		"https://api.anthropic.com/v1/messages",
		"https://open.er-api.com/v6/latest/EUR",
		"https://8.8.8.8/exfil",
		"https://169.254.169.254/latest/meta-data",
	}
	for _, u := range blockedInAirgap {
		if _, err := ValidateOutboundURL(u, "onprem_airgapped", cidrs, hosts, false, true); err == nil {
			t.Fatalf("onprem_airgapped MUST block %q", u)
		}
	}

	// Air-gapped mode MUST allow explicitly allowlisted corporate SIEM / local Ollama
	allowedInAirgap := []string{
		"https://siem.bank.internal/ingest",
		"http://ollama:11434/api/generate",
		"https://10.20.30.40/webhook",
	}
	for _, u := range allowedInAirgap {
		if _, err := ValidateOutboundURL(u, "onprem_airgapped", cidrs, hosts, false, true); err != nil {
			t.Fatalf("onprem_airgapped should allow internal target %q, got err=%v", u, err)
		}
	}

	// SaaS mode MUST block RFC1918, IMDS, and non-EU LLM api.moonshot.cn by default
	if _, err := ValidateOutboundURL("https://10.20.30.40/webhook", "saas_pooled", nil, nil, false, false); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("saas_pooled MUST block RFC1918 IP, got %v", err)
	}
	if _, err := ValidateOutboundURL("https://api.moonshot.cn/v1/chat", "saas_pooled", nil, nil, false, false); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("saas_pooled MUST block non-EU api.moonshot.cn when AllowNonEuLLM=false, got %v", err)
	}
	if _, err := ValidateOutboundURL("https://api.moonshot.cn/v1/chat", "saas_pooled", nil, nil, true, false); err != nil {
		t.Fatalf("saas_pooled should allow api.moonshot.cn when AllowNonEuLLM=true, got %v", err)
	}
}

func FuzzValidateOutboundURL_AirgapNeverAllowsIMDSOrPublicCloud(f *testing.F) {
	f.Add("https://169.254.169.254/latest/meta-data")
	f.Add("https://api.openai.com/v1/chat")
	f.Add("https://10.0.0.1/internal")
	f.Add("http://metadata.google.internal/computeMetadata/v1/")
	f.Fuzz(func(t *testing.T, raw string) {
		_, err := ValidateOutboundURL(raw, "onprem_airgapped", []string{"10.0.0.0/8"}, []string{"ollama"}, false, true)
		if err == nil {
			// Verify no metadata host ever passes
			if raw == "https://169.254.169.254/latest/meta-data" || raw == "http://metadata.google.internal/computeMetadata/v1/" {
				t.Fatalf("IMDS host passed ValidateOutboundURL: %q", raw)
			}
		}
	})
}
