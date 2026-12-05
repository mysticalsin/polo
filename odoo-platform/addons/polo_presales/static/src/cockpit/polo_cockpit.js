/** @odoo-module **/

import { Component, useState, onWillStart } from "@odoo/owl";
import { registry } from "@web/core/registry";
import { useService } from "@web/core/utils/hooks";
import { standardActionServiceProps } from "@web/webclient/actions/action_service";

export class PoloPresalesCockpit extends Component {
    static template = "polo_presales.Cockpit";
    static props = { ...standardActionServiceProps };

    setup() {
        this.orm = useService("orm");
        this.action = useService("action");
        this.notification = useService("notification");

        this.state = useState({
            loading: true,
            busy: false,
            error: null,
            activeTab: "overview",
            snapshot: null,
            // MemOS / Hindsight Workbench
            memoryContent: "",
            memoryTags: "module:presales",
            memoryNdaTier: "standard",
            memoryQuery: "",
            memoryResults: [],
            memoryNotice: null,
            // ADR-0004 Noisy-OR Quick-Scorer
            noisyOrInput: "0.95, 0.85",
            noisyOrResult: null,
            // All-66 Feature Directory Search
            featureQuery: "",
        });

        onWillStart(async () => {
            await this.loadSnapshot();
        });
    }

    setTab(tab) {
        this.state.activeTab = tab;
    }

    async loadSnapshot() {
        this.state.loading = true;
        this.state.error = null;
        try {
            this.state.snapshot = await this.orm.call(
                "polo.presales.engine",
                "get_cockpit_snapshot",
                []
            );
        } catch (err) {
            this.state.error =
                err?.data?.message || err?.message || "Failed to load Polo 360° Cockpit.";
        } finally {
            this.state.loading = false;
        }
    }

    formatMicros(micros) {
        const symbol = this.state.snapshot?.company?.currency_symbol || "€";
        const amount = Number(micros || 0) / 1_000_000;
        const formatted = amount.toLocaleString(undefined, {
            maximumFractionDigits: 0,
        });
        return `${symbol}${formatted}`;
    }

    formatBpsPct(bps) {
        const pct = Number(bps || 0) / 100;
        return `${pct.toFixed(2)}%`;
    }

    formatDateShort(iso) {
        if (!iso) {
            return "—";
        }
        return String(iso).slice(0, 10);
    }

    stageWidthPct(stageMicros) {
        const stages = this.state.snapshot?.stages || [];
        const maxVal = Math.max(
            1,
            ...stages.map((s) => Number(s.value_micros || 0))
        );
        return Math.max(4, Math.round((Number(stageMicros || 0) / maxVal) * 100));
    }

    openRecord(resModel, resId) {
        if (!resModel || !resId) {
            return;
        }
        this.action.doAction({
            type: "ir.actions.act_window",
            res_model: resModel,
            res_id: resId,
            views: [[false, "form"]],
        });
    }

    openOpportunity(oppId) {
        this.openRecord("crm.lead", oppId);
    }

    openModel(resModel, title, domain = []) {
        if (!resModel) {
            return;
        }
        this.action.doAction({
            type: "ir.actions.act_window",
            name: title || resModel,
            res_model: resModel,
            views: [
                [false, "list"],
                [false, "form"],
            ],
            domain: Array.isArray(domain) ? domain : [],
        });
    }

    openAction(xmlId) {
        if (!xmlId) {
            return;
        }
        this.action.doAction(xmlId);
    }

    openSettings() {
        this.action.doAction("polo_presales.action_polo_presales_config_settings");
    }

    get filteredFeatureDirectory() {
        const domains = this.state.snapshot?.feature_directory || [];
        const q = (this.state.featureQuery || "").trim().toLowerCase();
        if (!q) {
            return domains;
        }
        const results = [];
        for (const dom of domains) {
            const domainMatch =
                (dom.title || "").toLowerCase().includes(q) ||
                (dom.addon || "").toLowerCase().includes(q) ||
                (dom.feature_range || "").toLowerCase().includes(q);
            const matchedFeatures = domainMatch
                ? dom.features || []
                : (dom.features || []).filter(
                      (f) =>
                          (f.code || "").toLowerCase().includes(q) ||
                          (f.name || "").toLowerCase().includes(q) ||
                          (f.description || "").toLowerCase().includes(q) ||
                          (f.res_model || "").toLowerCase().includes(q)
                  );
            if (matchedFeatures.length) {
                results.push({ ...dom, features: matchedFeatures });
            }
        }
        return results;
    }

    get filteredFeatureCount() {
        return this.filteredFeatureDirectory.reduce(
            (acc, dom) => acc + (dom.features ? dom.features.length : 0),
            0
        );
    }

    async runNoisyOrScorer() {
        const rawParts = (this.state.noisyOrInput || "")
            .split(",")
            .map((part) => part.trim())
            .filter(Boolean);
        const weights = rawParts.map((p) => Number(p)).filter((n) => !Number.isNaN(n));
        if (!weights.length) {
            this.notification.add("Enter comma-separated weights between 0 and 1 (e.g. 0.95, 0.85).", {
                type: "warning",
            });
            return;
        }
        this.state.busy = true;
        try {
            const score = await this.orm.call(
                "polo.presales.engine",
                "score_evidence_noisy_or",
                [weights]
            );
            const pct = Number(score || 0) * 100;
            const band = pct >= 80 ? "HIGH" : pct >= 50 ? "MEDIUM" : "LOW";
            this.state.noisyOrResult = {
                weights,
                score: Number(score || 0).toFixed(4),
                pct: pct.toFixed(1),
                bps: Math.round(Number(score || 0) * 10000),
                band,
            };
        } catch (err) {
            this.notification.add(
                err?.data?.message || err?.message || "Failed to compute Noisy-OR score.",
                { type: "danger" }
            );
        } finally {
            this.state.busy = false;
        }
    }

    async acceptBidFact(factId) {
        this.state.busy = true;
        try {
            await this.orm.call("polo.presales.engine", "action_accept_bid_fact", [factId]);
            this.notification.add("BidFact accepted and promoted.", { type: "success" });
            await this.loadSnapshot();
        } catch (err) {
            this.notification.add(
                err?.data?.message || err?.message || "Failed to accept BidFact.",
                { type: "danger" }
            );
        } finally {
            this.state.busy = false;
        }
    }

    async dismissBidFact(factId) {
        this.state.busy = true;
        try {
            await this.orm.call("polo.presales.engine", "action_dismiss_bid_fact", [factId]);
            this.notification.add("BidFact dismissed (terminal).", { type: "warning" });
            await this.loadSnapshot();
        } catch (err) {
            this.notification.add(
                err?.data?.message || err?.message || "Failed to dismiss BidFact.",
                { type: "danger" }
            );
        } finally {
            this.state.busy = false;
        }
    }

    async approveKamDraft(draftId) {
        this.state.busy = true;
        try {
            await this.orm.call("polo.presales.engine", "action_approve_kam_draft", [draftId]);
            this.notification.add("KAM session draft approved & committed.", { type: "success" });
            await this.loadSnapshot();
        } catch (err) {
            this.notification.add(
                err?.data?.message || err?.message || "Failed to approve KAM draft.",
                { type: "danger" }
            );
        } finally {
            this.state.busy = false;
        }
    }

    async rejectKamDraft(draftId) {
        this.state.busy = true;
        try {
            await this.orm.call("polo.presales.engine", "action_reject_kam_draft", [draftId]);
            this.notification.add("KAM session draft rejected.", { type: "warning" });
            await this.loadSnapshot();
        } catch (err) {
            this.notification.add(
                err?.data?.message || err?.message || "Failed to reject KAM draft.",
                { type: "danger" }
            );
        } finally {
            this.state.busy = false;
        }
    }

    async retainMemory() {
        const content = (this.state.memoryContent || "").trim();
        if (!content) {
            this.notification.add("Enter memory content to retain.", { type: "warning" });
            return;
        }
        const tags = (this.state.memoryTags || "")
            .split(",")
            .map((t) => t.trim())
            .filter(Boolean);
        this.state.busy = true;
        try {
            const res = await this.orm.call("polo.presales.engine", "memory_retain", [content], {
                tags,
                nda_tier: this.state.memoryNdaTier,
            });
            this.state.memoryContent = "";
            this.state.memoryNotice = `Retained (${res.mode}, sync=${res.hindsight_sync_state}, scrubbed=${res.pii_redacted_count} PII item(s)).`;
            this.notification.add(this.state.memoryNotice, { type: "success" });
            await this.loadSnapshot();
        } catch (err) {
            this.notification.add(
                err?.data?.message || err?.message || "Failed to retain memory.",
                { type: "danger" }
            );
        } finally {
            this.state.busy = false;
        }
    }

    async recallMemory() {
        const query = (this.state.memoryQuery || "").trim();
        if (!query) {
            this.notification.add("Enter a query to recall memories.", { type: "warning" });
            return;
        }
        this.state.busy = true;
        try {
            const res = await this.orm.call("polo.presales.engine", "memory_recall", [query]);
            this.state.memoryResults = res.results || [];
            this.state.memoryNotice = `Found ${this.state.memoryResults.length} hit(s) via ${res.mode} (${res.bank_id}).`;
        } catch (err) {
            this.notification.add(
                err?.data?.message || err?.message || "Failed to recall memory.",
                { type: "danger" }
            );
        } finally {
            this.state.busy = false;
        }
    }
}

registry.category("actions").add("polo_presales.cockpit", PoloPresalesCockpit);
