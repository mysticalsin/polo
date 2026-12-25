/** @odoo-module **/

import { Component, onMounted, onWillUnmount, useRef, useState } from "@odoo/owl";
import { registry } from "@web/core/registry";
import { useService } from "@web/core/utils/hooks";
import { standardActionServiceProps } from "@web/webclient/actions/action_service";

const MICROS_PER_UNIT = 1_000_000n;
const TAB_STALE_MS = 30_000;
const UNDO_WINDOW_MS = 5_000;

const COCKPIT_TABS = [
    { id: "overview", label: "Overview & Pipeline" },
    { id: "gam", label: "Global Accounts" },
    { id: "kam", label: "Key Accounts" },
    { id: "rfp", label: "RFP & Claims" },
    { id: "engagement", label: "CS · E-Sign · Comms" },
    { id: "approvals", label: "Approvals (4-Eyes)" },
    { id: "memory_serum", label: "Memory & Governance" },
    { id: "features", label: "All 66 Capabilities" },
];

const ENUM_LABELS = {
    tier_d_no_ai: "NDA Tier-D · No AI Allowed",
    strict: "NDA Tier-C · Restricted",
    standard: "NDA Tier-B · Standard",
    public: "NDA Tier-A · Public",
    PROPOSED: "Proposed",
    APPLIED: "Accepted",
    DISMISSED: "Dismissed",
    SUPERSEDED: "Superseded",
    pending: "Pending Review",
    approved: "Approved",
    rejected: "Rejected",
    executed: "Executed",
    expired: "Expired",
    at_risk: "At Risk",
    critical: "Critical",
    healthy: "Healthy",
    active: "Active",
    draft: "Draft",
    onprem_airgapped: "Air-Gapped On-Prem · Zero Egress",
    saas_silo: "SaaS Silo · Dedicated DB",
    saas_pooled: "SaaS Pooled · RLS Enforced",
};

function toBigIntMicros(value) {
    if (value === null || value === undefined || value === "") {
        return 0n;
    }
    if (typeof value === "bigint") {
        return value;
    }
    if (typeof value === "number") {
        if (!Number.isFinite(value)) {
            return 0n;
        }
        return BigInt(Math.trunc(value));
    }
    const cleaned = String(value).trim();
    if (/^-?\d+$/.test(cleaned)) {
        return BigInt(cleaned);
    }
    return 0n;
}

function detectSessionUserId() {
    const info = globalThis.odoo?.session_info;
    if (info && Number.isInteger(info.uid)) {
        return info.uid;
    }
    const debugUid = globalThis.odoo?.__WOWL_DEBUG__?.root?.env?.services?.user?.userId;
    return Number.isInteger(debugUid) ? debugUid : null;
}

export class PoloPresalesCockpit extends Component {
    static template = "polo_presales.Cockpit";
    static props = { ...standardActionServiceProps };

    setup() {
        this.orm = useService("orm");
        this.action = useService("action");
        this.notification = useService("notification");

        this.paletteInputRef = useRef("paletteInput");
        this.postureWrapRef = useRef("postureWrap");
        this.lastFocusedEl = null;

        this._requestSeq = 0;
        this._supportsTabScoped = true;
        this._tabLoadedAt = {};
        this._prefetchedTabs = new Set();
        this._pendingDismissals = new Map();
        this._toastTimers = new Map();
        this._unmounted = false;

        this.tabs = COCKPIT_TABS;
        this.shortcutHint =
            typeof navigator !== "undefined" && /Mac|iPhone|iPad/i.test(navigator.platform || "")
                ? "⌘K"
                : "Ctrl+K";

        this.state = useState({
            loading: true,
            refreshing: false,
            error: null,
            activeTab: "overview",
            snapshot: null,
            busyKeys: {},
            // Tenant Isolation & Deployment Posture
            posture: null,
            postureOpen: false,
            // 4-Eyes Maker-Checker Approval Queue
            currentUserId: detectSessionUserId(),
            approvals: [],
            approvalsLoading: false,
            approvalsError: null,
            approvalReasonById: {},
            newApprovalAction: "serum.publish_prod",
            newApprovalSummary: "",
            newApprovalReason: "",
            // Cryptographic Audit Chain Verification
            chainVerifying: false,
            chainResult: null,
            chainError: null,
            // Memory Workbench
            memoryContent: "",
            memoryTags: "module:presales",
            memoryNdaTier: "standard",
            memoryQuery: "",
            memoryResults: [],
            memoryNotice: null,
            // Evidence Confidence Quick-Scorer
            noisyOrInput: "0.95, 0.85",
            noisyOrResult: null,
            // All-66 Capabilities Search
            featureQuery: "",
            // Instant 0ms Command Palette
            paletteOpen: false,
            paletteQuery: "",
            paletteIndex: 0,
            // Interactive In-Cockpit Toasts (Undo + Status + Error)
            toasts: [],
        });

        this._onKeyDown = (ev) => this._handleGlobalKeyDown(ev);
        this._onPointerDown = (ev) => this._handleOutsidePointerDown(ev);
        this._onPageHide = () => this._flushAllPendingDismissals();
        this._onVisibilityChange = () => {
            if (document.visibilityState === "hidden") {
                this._flushAllPendingDismissals();
            }
        };

        onMounted(() => {
            window.addEventListener("keydown", this._onKeyDown);
            document.addEventListener("pointerdown", this._onPointerDown);
            window.addEventListener("pagehide", this._onPageHide);
            document.addEventListener("visibilitychange", this._onVisibilityChange);
            void this.loadInitialData();
        });

        onWillUnmount(() => {
            this._unmounted = true;
            window.removeEventListener("keydown", this._onKeyDown);
            document.removeEventListener("pointerdown", this._onPointerDown);
            window.removeEventListener("pagehide", this._onPageHide);
            document.removeEventListener("visibilitychange", this._onVisibilityChange);
            this._flushAllPendingDismissals();
            for (const timer of this._toastTimers.values()) {
                clearTimeout(timer);
            }
            this._toastTimers.clear();
        });
    }

    isBusy(key) {
        return Boolean(this.state.busyKeys[key]);
    }

    _setBusy(key, busy) {
        if (busy) {
            this.state.busyKeys[key] = true;
        } else {
            delete this.state.busyKeys[key];
        }
    }

    humanLabel(raw) {
        if (raw === null || raw === undefined || raw === "") {
            return "—";
        }
        const key = String(raw);
        if (ENUM_LABELS[key]) {
            return ENUM_LABELS[key];
        }
        return key
            .replace(/_/g, " ")
            .replace(/\b\w/g, (ch) => ch.toUpperCase());
    }

    get deploymentModeCode() {
        return (
            this.state.posture?.deployment_mode ||
            this.state.snapshot?.deployment_mode ||
            "saas_pooled"
        );
    }

    get deploymentModeLabel() {
        return this.humanLabel(this.deploymentModeCode);
    }

    get deploymentModeClass() {
        const mode = this.deploymentModeCode;
        if (mode === "onprem_airgapped") {
            return "is-airgap";
        }
        if (mode === "saas_silo") {
            return "is-silo";
        }
        return "is-pooled";
    }

    get postureEncryptionVersion() {
        return (this.state.posture && this.state.posture.encryption_version) || "enc:v2";
    }

    get postureCompanyName() {
        return (
            (this.state.snapshot && this.state.snapshot.company && this.state.snapshot.company.name) ||
            (this.state.posture && this.state.posture.company_name) ||
            "Active Company"
        );
    }

    get postureRlsLabel() {
        return this.state.posture && this.state.posture.rls_enforced === true
            ? "Row-Level Enforced"
            : "Company Domain";
    }

    onPostureVerifyChain() {
        this.state.postureOpen = false;
        this.setTab("memory_serum");
        void this.verifyAuditChain();
    }

    onPostureOpenApprovals() {
        this.state.postureOpen = false;
        this.setTab("approvals");
    }

    clearFeatureQuery() {
        this.state.featureQuery = "";
    }

    setPaletteIndex(idx) {
        this.state.paletteIndex = idx;
    }

    get pendingApprovalsCount() {
        return this.state.approvals.filter((r) => r.status === "pending").length;
    }

    async loadInitialData() {
        await Promise.all([
            this.loadSnapshot({ tab: this.state.activeTab }),
            this.loadSystemPosture(),
            this.loadApprovalQueue({ silent: true }),
        ]);
    }

    async _callSnapshotRpc(tabs) {
        if (this._supportsTabScoped && Array.isArray(tabs) && tabs.length) {
            try {
                return await this.orm.call(
                    "polo.presales.engine",
                    "get_cockpit_snapshot",
                    [],
                    { tabs }
                );
            } catch (err) {
                const msg = String(err?.data?.message || err?.message || "");
                if (/unexpected keyword|got an unexpected|tabs/i.test(msg)) {
                    this._supportsTabScoped = false;
                } else {
                    throw err;
                }
            }
        }
        return await this.orm.call("polo.presales.engine", "get_cockpit_snapshot", []);
    }

    async loadSnapshot({ tab = null, force = false } = {}) {
        const targetTab = tab || this.state.activeTab;
        const lastLoaded = this._tabLoadedAt[targetTab] || 0;
        if (!force && this.state.snapshot && Date.now() - lastLoaded < TAB_STALE_MS) {
            return;
        }

        const seq = ++this._requestSeq;
        if (!this.state.snapshot) {
            this.state.loading = true;
        } else {
            this.state.refreshing = true;
        }
        this.state.error = null;

        try {
            const payload = await this._callSnapshotRpc(targetTab ? [targetTab] : null);
            if (this._unmounted || seq !== this._requestSeq) {
                return;
            }
            this.state.snapshot = this.state.snapshot
                ? { ...this.state.snapshot, ...payload }
                : payload;
            if (Number.isInteger(payload?.current_user_id)) {
                this.state.currentUserId = payload.current_user_id;
            }
            const now = Date.now();
            this._tabLoadedAt[targetTab] = now;
            if (!this._supportsTabScoped) {
                for (const t of this.tabs) {
                    this._tabLoadedAt[t.id] = now;
                }
            }
        } catch (err) {
            if (this._unmounted || seq !== this._requestSeq) {
                return;
            }
            this.state.error =
                err?.data?.message ||
                err?.message ||
                "Unable to load Polo 360° workspace data. Check your connection and retry.";
        } finally {
            if (!this._unmounted && seq === this._requestSeq) {
                this.state.loading = false;
                this.state.refreshing = false;
            }
        }
    }

    prefetchTab(tabId) {
        if (!tabId || tabId === "approvals" || this._prefetchedTabs.has(tabId)) {
            return;
        }
        const lastLoaded = this._tabLoadedAt[tabId] || 0;
        if (Date.now() - lastLoaded < TAB_STALE_MS) {
            return;
        }
        this._prefetchedTabs.add(tabId);
        if (!this._supportsTabScoped) {
            return;
        }
        this._callSnapshotRpc([tabId])
            .then((payload) => {
                if (this._unmounted || !payload) {
                    return;
                }
                this.state.snapshot = this.state.snapshot
                    ? { ...this.state.snapshot, ...payload }
                    : payload;
                this._tabLoadedAt[tabId] = Date.now();
            })
            .catch(() => {
                this._prefetchedTabs.delete(tabId);
            });
    }

    setTab(tab) {
        this.state.activeTab = tab;
        if (tab === "approvals") {
            void this.loadApprovalQueue();
        } else {
            void this.loadSnapshot({ tab });
        }
    }

    onTabKeyDown(ev, idx) {
        const len = this.tabs.length;
        let nextIdx = null;
        if (ev.key === "ArrowRight") {
            nextIdx = (idx + 1) % len;
        } else if (ev.key === "ArrowLeft") {
            nextIdx = (idx - 1 + len) % len;
        } else if (ev.key === "Home") {
            nextIdx = 0;
        } else if (ev.key === "End") {
            nextIdx = len - 1;
        }
        if (nextIdx !== null) {
            ev.preventDefault();
            const target = this.tabs[nextIdx];
            this.setTab(target.id);
            const btn = ev.currentTarget.parentElement?.querySelector(
                `#polo-tab-${target.id}`
            );
            btn?.focus();
        }
    }

    async loadSystemPosture() {
        try {
            const res = await this.orm.call(
                "polo.presales.engine",
                "get_system_posture",
                []
            );
            if (!this._unmounted && res) {
                this.state.posture = res;
                if (Number.isInteger(res.current_user_id)) {
                    this.state.currentUserId = res.current_user_id;
                }
            }
        } catch {
            if (!this._unmounted && !this.state.posture) {
                this.state.posture = {
                    deployment_mode: "saas_pooled",
                    rls_enforced: false,
                    external_egress_blocked: false,
                    encryption_version: "enc:v2",
                    company_name: this.state.snapshot?.company?.name || "Active Tenant",
                };
            }
        }
    }

    togglePosturePopover() {
        this.state.postureOpen = !this.state.postureOpen;
    }

    async loadApprovalQueue({ silent = false } = {}) {
        if (!silent) {
            this.state.approvalsLoading = true;
            this.state.approvalsError = null;
        }
        try {
            const res = await this.orm.call(
                "polo.presales.engine",
                "get_approval_queue",
                []
            );
            if (this._unmounted) {
                return;
            }
            if (Array.isArray(res)) {
                this.state.approvals = res;
            } else if (res && (Array.isArray(res.requests) || Array.isArray(res.items))) {
                this.state.approvals = res.requests || res.items;
                if (Number.isInteger(res.current_user_id)) {
                    this.state.currentUserId = res.current_user_id;
                }
            } else {
                this.state.approvals = [];
            }
        } catch (err) {
            if (!this._unmounted && !silent) {
                this.state.approvalsError =
                    err?.data?.message ||
                    err?.message ||
                    "4-Eyes approval queue service is not enabled on this server yet.";
            }
        } finally {
            if (!this._unmounted) {
                this.state.approvalsLoading = false;
            }
        }
    }

    isSelfApprovalBlocked(req) {
        if (!req || !this.state.currentUserId) {
            return false;
        }
        return Number(req.maker_user_id) === Number(this.state.currentUserId);
    }

    async submitApprovalRequest() {
        const summary = (this.state.newApprovalSummary || "").trim();
        const reason = (this.state.newApprovalReason || "").trim();
        if (!summary || reason.length < 15) {
            this._pushToast({
                tone: "warning",
                message: "Provide a summary and at least 15 characters of justification.",
            });
            return;
        }
        this._setBusy("submit_approval", true);
        try {
            await this.orm.call("polo.presales.engine", "submit_approval_request", [], {
                action_type: this.state.newApprovalAction,
                summary,
                reason,
            });
            this.state.newApprovalSummary = "";
            this.state.newApprovalReason = "";
            this._pushToast({
                tone: "success",
                message: "Submitted to 4-Eyes Approval Queue for second-reviewer sign-off.",
            });
            await this.loadApprovalQueue();
        } catch (err) {
            this._pushToast({
                tone: "danger",
                message:
                    err?.data?.message ||
                    err?.message ||
                    "Unable to submit 4-Eyes approval request.",
            });
        } finally {
            this._setBusy("submit_approval", false);
        }
    }

    async decideApprovalRequest(req, decision) {
        if (decision === "approve" && this.isSelfApprovalBlocked(req)) {
            this._pushToast({
                tone: "warning",
                message: "Initiated by you — second authorized reviewer required (Separation of Duties).",
            });
            return;
        }
        const key = `approval:${req.id}`;
        const reason = (this.state.approvalReasonById[req.id] || "").trim();
        this._setBusy(key, true);
        try {
            await this.orm.call(
                "polo.presales.engine",
                "decide_approval_request",
                [req.id, decision],
                {
                    reason,
                    expected_payload_sha256: req.payload_sha256 || "",
                }
            );
            this.state.approvals = this.state.approvals.map((item) =>
                item.id === req.id
                    ? { ...item, status: decision === "approve" ? "approved" : "rejected" }
                    : item
            );
            this._pushToast({
                tone: "success",
                message:
                    decision === "approve"
                        ? "Request approved and executed under 4-Eyes dual control."
                        : "Request rejected and logged to the immutable audit trail.",
            });
        } catch (err) {
            this._pushToast({
                tone: "danger",
                message:
                    err?.data?.message ||
                    err?.message ||
                    "Unable to record 4-Eyes decision.",
            });
        } finally {
            this._setBusy(key, false);
        }
    }

    async verifyAuditChain() {
        this.state.chainVerifying = true;
        this.state.chainError = null;
        try {
            const res = await this.orm.call(
                "polo.presales.engine",
                "verify_audit_chain",
                []
            );
            if (!this._unmounted) {
                const brokenSeq = res?.broken_at_seq;
                this.state.chainResult = {
                    valid: Boolean(res?.valid ?? res?.ok ?? false),
                    checkedCount: Number(res?.checked ?? res?.checked_count ?? res?.verified_count ?? 0),
                    headHash: String(res?.head_hash || res?.root_hash || "—"),
                    verifiedAt: res?.verified_at || new Date().toISOString(),
                    brokenEntryUuid:
                        res?.broken_entry_uuid ||
                        (brokenSeq !== null && brokenSeq !== undefined ? `seq #${brokenSeq}` : null),
                    detail: res?.detail || res?.message || "",
                };
                if (this.state.chainResult.valid) {
                    this._pushToast({
                        tone: "success",
                        message: `Audit chain verified across ${this.state.chainResult.checkedCount} immutable entries.`,
                    });
                } else {
                    this._pushToast({
                        tone: "danger",
                        message: `Audit chain integrity failure detected at entry ${this.state.chainResult.brokenEntryUuid || "unknown"}.`,
                    });
                }
            }
        } catch (err) {
            if (!this._unmounted) {
                this.state.chainError =
                    err?.data?.message ||
                    err?.message ||
                    "Unable to verify cryptographic audit chain.";
                this._pushToast({ tone: "danger", message: this.state.chainError });
            }
        } finally {
            if (!this._unmounted) {
                this.state.chainVerifying = false;
            }
        }
    }

    /* ─── Exact 64-Bit BigInt Monetary Micros Formatting ─── */
    formatMicros(micros) {
        const symbol = this.state.snapshot?.company?.currency_symbol || "€";
        const val = toBigIntMicros(micros);
        const negative = val < 0n;
        const abs = negative ? -val : val;
        const whole = abs / MICROS_PER_UNIT;
        const rem = abs % MICROS_PER_UNIT;
        const roundedWhole = rem >= 500_000n ? whole + 1n : whole;
        const formatted = new Intl.NumberFormat(undefined, {
            useGrouping: true,
        }).format(roundedWhole);
        return `${negative ? "-" : ""}${symbol}${formatted}`;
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

    stageScaleRatio(stageMicros) {
        const stages = this.state.snapshot?.stages || [];
        let maxVal = 1n;
        for (const st of stages) {
            const v = toBigIntMicros(st.value_micros);
            if (v > maxVal) {
                maxVal = v;
            }
        }
        const cur = toBigIntMicros(stageMicros);
        const bps = Number((cur * 1000n) / maxVal);
        return Math.max(0.04, Math.min(1, bps / 1000)).toFixed(3);
    }

    onRowKeyDown(ev, callback) {
        if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            callback();
        }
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

    /* ─── Command Palette (0ms Instant Open/Close + Roving Keyboard Nav) ─── */
    openPalette() {
        this.lastFocusedEl = document.activeElement;
        this.state.paletteOpen = true;
        this.state.paletteQuery = "";
        this.state.paletteIndex = 0;
        queueMicrotask(() => {
            this.paletteInputRef.el?.focus();
        });
    }

    closePalette() {
        this.state.paletteOpen = false;
        this.state.paletteQuery = "";
        this.state.paletteIndex = 0;
        if (this.lastFocusedEl && typeof this.lastFocusedEl.focus === "function") {
            this.lastFocusedEl.focus();
        }
    }

    get paletteCommands() {
        const q = (this.state.paletteQuery || "").trim().toLowerCase();
        const items = [];

        for (const tab of this.tabs) {
            items.push({
                id: `tab:${tab.id}`,
                title: tab.label,
                section: "Workspace Tab",
                keywords: `tab ${tab.label} ${tab.id}`.toLowerCase(),
                run: () => this.setTab(tab.id),
            });
        }

        items.push(
            {
                id: "cmd:verify-chain",
                title: "Verify Cryptographic Audit Chain",
                section: "Governance",
                keywords: "verify audit chain integrity sha256 governance".toLowerCase(),
                run: () => {
                    this.setTab("memory_serum");
                    void this.verifyAuditChain();
                },
            },
            {
                id: "cmd:settings",
                title: "Open Workspace Settings",
                section: "Administration",
                keywords: "settings configuration secrets posture".toLowerCase(),
                run: () => this.openSettings(),
            }
        );

        for (const opp of this.state.snapshot?.opportunities || []) {
            items.push({
                id: `opp:${opp.id}`,
                title: `${opp.opp_code || ""} · ${opp.name}`.trim(),
                section: "Opportunity",
                keywords: `${opp.opp_code} ${opp.name} ${opp.partner_name || ""}`.toLowerCase(),
                run: () => this.openOpportunity(opp.id),
            });
        }

        for (const acc of this.state.snapshot?.gam?.global_accounts || []) {
            items.push({
                id: `acc:${acc.id}`,
                title: acc.name,
                section: "Global Account",
                keywords: `account gam ${acc.name} ${acc.global_countries_summary || ""}`.toLowerCase(),
                run: () => this.openRecord("res.partner", acc.id),
            });
        }

        for (const dom of this.state.snapshot?.feature_directory || []) {
            for (const feat of dom.features || []) {
                items.push({
                    id: `feat:${feat.code}`,
                    title: `${feat.code} · ${feat.name}`,
                    section: dom.title,
                    keywords: `${feat.code} ${feat.name} ${feat.description || ""} ${dom.title}`.toLowerCase(),
                    run: () => this.openModel(feat.res_model, `${feat.code} · ${feat.name}`, feat.domain),
                });
            }
        }

        const filtered = q ? items.filter((item) => item.keywords.includes(q)) : items.slice(0, 18);
        return filtered.slice(0, 24);
    }

    onPaletteInput(ev) {
        this.state.paletteQuery = ev.target.value;
        this.state.paletteIndex = 0;
    }

    onPaletteKeyDown(ev) {
        const list = this.paletteCommands;
        if (ev.key === "ArrowDown") {
            ev.preventDefault();
            if (list.length) {
                this.state.paletteIndex = (this.state.paletteIndex + 1) % list.length;
            }
        } else if (ev.key === "ArrowUp") {
            ev.preventDefault();
            if (list.length) {
                this.state.paletteIndex = (this.state.paletteIndex - 1 + list.length) % list.length;
            }
        } else if (ev.key === "Enter") {
            ev.preventDefault();
            const chosen = list[this.state.paletteIndex];
            if (chosen) {
                this.runPaletteCommand(chosen);
            }
        } else if (ev.key === "Escape") {
            ev.preventDefault();
            this.closePalette();
        }
    }

    runPaletteCommand(cmd) {
        this.closePalette();
        cmd.run();
    }

    _handleGlobalKeyDown(ev) {
        if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
            ev.preventDefault();
            if (this.state.paletteOpen) {
                this.closePalette();
            } else {
                this.openPalette();
            }
        } else if (ev.key === "Escape") {
            if (this.state.paletteOpen) {
                this.closePalette();
            } else if (this.state.postureOpen) {
                this.state.postureOpen = false;
            }
        }
    }

    _handleOutsidePointerDown(ev) {
        if (
            this.state.postureOpen &&
            this.postureWrapRef.el &&
            !this.postureWrapRef.el.contains(ev.target)
        ) {
            this.state.postureOpen = false;
        }
    }

    /* ─── In-Cockpit Toast System (with Timed Undo) ─── */
    _pushToast({ id = null, tone = "info", message, undoLabel = null, onUndo = null, duration = 4500 }) {
        const toastId = id || `t_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
        this.dismissToast(toastId);
        this.state.toasts = [
            ...this.state.toasts,
            { id: toastId, tone, message, undoLabel, onUndo },
        ];
        if (duration > 0) {
            const timer = setTimeout(() => {
                this.dismissToast(toastId);
            }, duration);
            this._toastTimers.set(toastId, timer);
        }
        return toastId;
    }

    dismissToast(toastId) {
        const timer = this._toastTimers.get(toastId);
        if (timer) {
            clearTimeout(timer);
            this._toastTimers.delete(toastId);
        }
        this.state.toasts = this.state.toasts.filter((t) => t.id !== toastId);
    }

    triggerToastUndo(toast) {
        this.dismissToast(toast.id);
        if (typeof toast.onUndo === "function") {
            toast.onUndo();
        }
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
                (dom.feature_range || "").toLowerCase().includes(q);
            const matchedFeatures = domainMatch
                ? dom.features || []
                : (dom.features || []).filter(
                      (f) =>
                          (f.code || "").toLowerCase().includes(q) ||
                          (f.name || "").toLowerCase().includes(q) ||
                          (f.description || "").toLowerCase().includes(q)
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
            this._pushToast({
                tone: "warning",
                message: "Enter comma-separated evidence weights between 0 and 1 (e.g. 0.95, 0.85).",
            });
            return;
        }
        this._setBusy("scorer", true);
        try {
            const score = await this.orm.call(
                "polo.presales.engine",
                "score_evidence_noisy_or",
                [weights]
            );
            const pct = Number(score || 0) * 100;
            const band = pct >= 85 ? "VERIFIED" : pct >= 55 ? "PROBABLE" : "POSSIBLE";
            this.state.noisyOrResult = {
                weights,
                score: Number(score || 0).toFixed(4),
                pct: pct.toFixed(1),
                bps: Math.round(Number(score || 0) * 10000),
                band,
            };
        } catch (err) {
            this._pushToast({
                tone: "danger",
                message:
                    err?.data?.message || err?.message || "Failed to calculate confidence score.",
            });
        } finally {
            this._setBusy("scorer", false);
        }
    }

    async acceptBidFact(factId) {
        const key = `fact:${factId}`;
        const prevFacts = this.state.snapshot?.bid_facts || [];
        const prevFact = prevFacts.find((f) => f.id === factId);
        if (!prevFact) {
            return;
        }
        this._setBusy(key, true);
        this.state.snapshot.bid_facts = prevFacts.map((f) =>
            f.id === factId ? { ...f, status: "APPLIED" } : f
        );
        try {
            await this.orm.call("polo.presales.engine", "action_accept_bid_fact", [factId]);
            this._pushToast({
                tone: "success",
                message: "Claim accepted and promoted to the compliance matrix.",
            });
            this._tabLoadedAt.rfp = 0;
        } catch (err) {
            this.state.snapshot.bid_facts = prevFacts;
            this._pushToast({
                tone: "danger",
                message: err?.data?.message || err?.message || "Unable to accept claim.",
            });
        } finally {
            this._setBusy(key, false);
        }
    }

    /**
     * Client-buffered 5-second Undo toast for terminal BidFact dismissal.
     * Optimistic UI updates in <16ms; clicking Undo cancels timer with 0 RPC calls;
     * timer expiry or pagehide flushes the terminal dismissal to Odoo.
     */
    dismissBidFact(factId) {
        if (this._pendingDismissals.has(factId)) {
            return;
        }
        const prevFacts = this.state.snapshot?.bid_facts || [];
        const prevFact = prevFacts.find((f) => f.id === factId);
        if (!prevFact || prevFact.status === "DISMISSED") {
            return;
        }

        const previousStatus = prevFact.status;
        this.state.snapshot.bid_facts = prevFacts.map((f) =>
            f.id === factId ? { ...f, status: "DISMISSED" } : f
        );

        const toastId = `undo_dismiss_${factId}`;
        const timer = setTimeout(() => {
            void this._commitDismissBidFact(factId);
        }, UNDO_WINDOW_MS);

        this._pendingDismissals.set(factId, {
            timer,
            previousStatus,
            toastId,
        });

        this._pushToast({
            id: toastId,
            tone: "warning",
            message: "Claim queued for permanent dismissal (commits in 5s).",
            undoLabel: "Undo Dismiss",
            duration: UNDO_WINDOW_MS,
            onUndo: () => this.undoDismissBidFact(factId),
        });
    }

    undoDismissBidFact(factId) {
        const pending = this._pendingDismissals.get(factId);
        if (!pending) {
            return;
        }
        clearTimeout(pending.timer);
        this._pendingDismissals.delete(factId);
        if (this.state.snapshot?.bid_facts) {
            this.state.snapshot.bid_facts = this.state.snapshot.bid_facts.map((f) =>
                f.id === factId ? { ...f, status: pending.previousStatus } : f
            );
        }
        this._pushToast({
            tone: "info",
            message: "Dismissal canceled — claim restored to Proposed.",
            duration: 2800,
        });
    }

    async _commitDismissBidFact(factId) {
        const pending = this._pendingDismissals.get(factId);
        if (!pending) {
            return;
        }
        clearTimeout(pending.timer);
        this._pendingDismissals.delete(factId);
        this.dismissToast(pending.toastId);

        const key = `fact:${factId}`;
        this._setBusy(key, true);
        try {
            await this.orm.call("polo.presales.engine", "action_dismiss_bid_fact", [factId]);
            if (!this._unmounted) {
                this._tabLoadedAt.rfp = 0;
            }
        } catch (err) {
            if (!this._unmounted) {
                if (this.state.snapshot?.bid_facts) {
                    this.state.snapshot.bid_facts = this.state.snapshot.bid_facts.map((f) =>
                        f.id === factId ? { ...f, status: pending.previousStatus } : f
                    );
                }
                this._pushToast({
                    tone: "danger",
                    message:
                        err?.data?.message || err?.message || "Unable to dismiss claim.",
                });
            }
        } finally {
            if (!this._unmounted) {
                this._setBusy(key, false);
            }
        }
    }

    _flushAllPendingDismissals() {
        for (const factId of Array.from(this._pendingDismissals.keys())) {
            void this._commitDismissBidFact(factId);
        }
    }

    async approveKamDraft(draftId) {
        const key = `draft:${draftId}`;
        const prevDrafts = this.state.snapshot?.kam?.drafts || [];
        this._setBusy(key, true);
        this.state.snapshot.kam.drafts = prevDrafts.filter((d) => d.id !== draftId);
        try {
            await this.orm.call("polo.presales.engine", "action_approve_kam_draft", [draftId]);
            this._pushToast({
                tone: "success",
                message: "Session draft approved and committed.",
            });
            this._tabLoadedAt.kam = 0;
        } catch (err) {
            this.state.snapshot.kam.drafts = prevDrafts;
            this._pushToast({
                tone: "danger",
                message: err?.data?.message || err?.message || "Unable to approve session draft.",
            });
        } finally {
            this._setBusy(key, false);
        }
    }

    async rejectKamDraft(draftId) {
        const key = `draft:${draftId}`;
        const prevDrafts = this.state.snapshot?.kam?.drafts || [];
        this._setBusy(key, true);
        this.state.snapshot.kam.drafts = prevDrafts.filter((d) => d.id !== draftId);
        try {
            await this.orm.call("polo.presales.engine", "action_reject_kam_draft", [draftId]);
            this._pushToast({
                tone: "warning",
                message: "Session draft rejected — no account records modified.",
            });
            this._tabLoadedAt.kam = 0;
        } catch (err) {
            this.state.snapshot.kam.drafts = prevDrafts;
            this._pushToast({
                tone: "danger",
                message: err?.data?.message || err?.message || "Unable to reject session draft.",
            });
        } finally {
            this._setBusy(key, false);
        }
    }

    async retainMemory() {
        const content = (this.state.memoryContent || "").trim();
        if (!content) {
            this._pushToast({
                tone: "warning",
                message: "Enter a bid lesson or account insight to retain.",
            });
            return;
        }
        const tags = (this.state.memoryTags || "")
            .split(",")
            .map((t) => t.trim())
            .filter(Boolean);
        this._setBusy("memory_retain", true);
        try {
            const res = await this.orm.call("polo.presales.engine", "memory_retain", [content], {
                tags,
                nda_tier: this.state.memoryNdaTier,
            });
            this.state.memoryContent = "";
            const redacted = Number(res?.pii_redacted_count || 0);
            this.state.memoryNotice =
                redacted > 0
                    ? `Insight retained (${redacted} sensitive item(s) automatically redacted).`
                    : "Insight retained and indexed for this company.";
            this._pushToast({ tone: "success", message: this.state.memoryNotice });
            this._tabLoadedAt.memory_serum = 0;
        } catch (err) {
            this._pushToast({
                tone: "danger",
                message: err?.data?.message || err?.message || "Unable to retain insight.",
            });
        } finally {
            this._setBusy("memory_retain", false);
        }
    }

    async recallMemory() {
        const query = (this.state.memoryQuery || "").trim();
        if (!query) {
            this._pushToast({
                tone: "warning",
                message: "Enter a topic or keyword to search retained insights.",
            });
            return;
        }
        this._setBusy("memory_recall", true);
        try {
            const res = await this.orm.call("polo.presales.engine", "memory_recall", [query]);
            this.state.memoryResults = res?.results || [];
            this.state.memoryNotice = `Found ${this.state.memoryResults.length} matching insight(s).`;
        } catch (err) {
            this._pushToast({
                tone: "danger",
                message: err?.data?.message || err?.message || "Unable to search insights.",
            });
        } finally {
            this._setBusy("memory_recall", false);
        }
    }
}

registry.category("actions").add("polo_presales.cockpit", PoloPresalesCockpit);
