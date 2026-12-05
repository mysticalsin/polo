package serum

import (
	"context"
	"testing"
	"time"
)

func TestSerumToolPolicyFixesDryRunAndSalesToolkitsScope(t *testing.T) {
	store := NewInMemoryPolicyStore()
	eval := NewEvaluator(store, "production")
	ctx := context.Background()

	// 1. Fail-closed when no policy is published
	dec := eval.EvaluateTool(ctx, 1, "production", "opportunities.list", false)
	if dec.Allowed || dec.Status != "not_configured" {
		t.Fatalf("expected fail-closed not_configured, got %+v", dec)
	}

	// Publish tools policy: allowWriteTools=false, sales_toolkits_list in allowedTools
	if err := store.PutPolicy(PolicyRecord{
		VersionID:   10,
		CompanyID:   1,
		Environment: "production",
		ConfigKey:   SurfaceTools,
		Config: map[string]any{
			"enabled":                    true,
			"registryMode":               "explicit_allowlist",
			"allowedTools":               []any{"sales_toolkits_list", "crm_create_deal", "kam_ingest_transcript"},
			"allowWriteTools":            false,
			"requireDryRunForWriteTools": true,
			"allowKamStagingTools":       true,
		},
	}); err != nil {
		t.Fatalf("PutPolicy: %v", err)
	}

	// 2. sales_toolkits_list MUST map to 'read' scope and succeed even when allowWriteTools=false!
	stk := eval.EvaluateTool(ctx, 1, "production", "sales_toolkits_list", false)
	if !stk.Allowed || stk.Scope != "read" {
		t.Fatalf("expected sales_toolkits_list allowed as 'read' scope, got %+v", stk)
	}

	// 3. crm_create_deal denied when allowWriteTools=false
	denyWrite := eval.EvaluateTool(ctx, 1, "production", "crm_create_deal", false)
	if denyWrite.Allowed || denyWrite.Code != "SERUM_WRITE_DISABLED" {
		t.Fatalf("expected SERUM_WRITE_DISABLED, got %+v", denyWrite)
	}

	// 4. Enable allowWriteTools=true WITH requireDryRunForWriteTools=true:
	//    dryRun=false MUST be denied (proving we NEVER hardcode dryRun=true!)
	//    dryRun=true MUST be allowed!
	_ = store.PutPolicy(PolicyRecord{
		VersionID:   11,
		CompanyID:   1,
		Environment: "production",
		ConfigKey:   SurfaceTools,
		Config: map[string]any{
			"enabled":                    true,
			"registryMode":               "explicit_allowlist",
			"allowedTools":               []any{"crm_create_deal"},
			"allowWriteTools":            true,
			"requireDryRunForWriteTools": true,
		},
	})

	denyLive := eval.EvaluateTool(ctx, 1, "production", "crm_create_deal", false)
	if denyLive.Allowed || denyLive.Code != "SERUM_DRY_RUN_REQUIRED" {
		t.Fatalf("expected SERUM_DRY_RUN_REQUIRED when dryRun=false, got %+v", denyLive)
	}
	allowDry := eval.EvaluateTool(ctx, 1, "production", "crm_create_deal", true)
	if !allowDry.Allowed || !allowDry.DryRun {
		t.Fatalf("expected crm_create_deal allowed when dryRun=true, got %+v", allowDry)
	}
}

func TestSerumAgentAutonomyAndApprovalEnforcement(t *testing.T) {
	store := NewInMemoryPolicyStore()
	eval := NewEvaluator(store, "production")
	ctx := context.Background()

	// Autonomy='write' or 'autonomous' or 'unrestricted' MUST be blocked even when approvalConfirmed=true!
	for _, badMode := range []string{"write", "autonomous", "unrestricted_exec"} {
		_ = store.PutPolicy(PolicyRecord{
			VersionID:   20,
			CompanyID:   1,
			Environment: "production",
			ConfigKey:   SurfaceAgents,
			Config: map[string]any{
				"enabled":               true,
				"humanApprovalRequired": true,
				"autonomy":              badMode,
				"allowedAgentIds":       []any{"rfp-compliance-fill"},
				"maxConcurrentRuns":     4,
			},
		})
		dec := eval.EvaluateAgent(ctx, 1, "production", "rfp-compliance-fill", true, 0)
		if dec.Allowed || dec.Code != "SERUM_AUTONOMY_BLOCKED" {
			t.Fatalf("expected autonomy %q blocked, got %+v", badMode, dec)
		}
	}

	// Safe propose_only mode
	_ = store.PutPolicy(PolicyRecord{
		VersionID:   21,
		CompanyID:   1,
		Environment: "production",
		ConfigKey:   SurfaceAgents,
		Config: map[string]any{
			"enabled":               true,
			"humanApprovalRequired": true,
			"autonomy":              "propose_only",
			"allowedAgentIds":       []any{"rfp-compliance-fill"},
			"maxConcurrentRuns":     2,
		},
	})

	// Missing human approval -> denied
	if dec := eval.EvaluateAgent(ctx, 1, "production", "rfp-compliance-fill", false, 0); dec.Allowed {
		t.Fatalf("expected denial when approvalConfirmed=false")
	}
	// Unknown agent -> denied
	if dec := eval.EvaluateAgent(ctx, 1, "production", "rogue-agent", true, 0); dec.Allowed {
		t.Fatalf("expected denial for non-allowlisted agent")
	}
	// Concurrency cap hit -> denied
	if dec := eval.EvaluateAgent(ctx, 1, "production", "rfp-compliance-fill", true, 2); dec.Allowed {
		t.Fatalf("expected denial when concurrency cap exhausted")
	}
	// Valid -> allowed
	if dec := eval.EvaluateAgent(ctx, 1, "production", "rfp-compliance-fill", true, 1); !dec.Allowed {
		t.Fatalf("expected valid propose_only approved run allowed, got %+v", dec)
	}
}

func TestSerumAll8SurfacesAndSecretGuard(t *testing.T) {
	store := NewInMemoryPolicyStore()
	// Raw secret leak guard
	err := store.PutPolicy(PolicyRecord{
		CompanyID:   1,
		Environment: "dev",
		ConfigKey:   SurfaceConnectors,
		Config: map[string]any{
			"enabled": true,
			"apiKey":  "sk-live-1234567890abcdef",
		},
	})
	if err == nil {
		t.Fatalf("expected raw secret material in SERUM config to be rejected")
	}

	// Connector 30-day test evidence check
	_ = store.PutPolicy(PolicyRecord{
		VersionID:   30,
		CompanyID:   1,
		Environment: "production",
		ConfigKey:   SurfaceConnectors,
		PolicyName:  "outbound_webhook",
		Config: map[string]any{
			"enabled":               true,
			"secretRefs":            []any{"vault://webhooks/secret"},
			"connectorMode":         "approved_write",
			"requireConnectionTest": true,
		},
	})
	eval := NewEvaluator(store, "production")
	ctx := context.Background()
	if dec := eval.EvaluateConnector(ctx, 1, "production", "outbound_webhook", true, true, false); dec.Allowed {
		t.Fatalf("expected denial without <30d passing connector test")
	}
	store.RecordConnectorTest(1, "outbound_webhook", time.Now().Add(-2*time.Hour))
	if dec := eval.EvaluateConnector(ctx, 1, "production", "outbound_webhook", true, true, false); !dec.Allowed {
		t.Fatalf("expected allow after fresh connector test, got %+v", dec)
	}

	// All 8 surfaces fail closed when unconfigured
	emptyEval := NewEvaluator(NewInMemoryPolicyStore(), "production")
	for _, surface := range AllSurfaces {
		dec := emptyEval.EvaluateSurface(ctx, 1, "production", surface, "test-subject", nil)
		if dec.Allowed {
			t.Fatalf("surface %q must fail closed when unconfigured", surface)
		}
	}
}
