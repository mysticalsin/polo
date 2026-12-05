import http from 'node:http';
import crypto from 'node:crypto';

const PORT = Number(process.env.BENCH_PORT || 18401);
const BENCH_API_KEY = 'polo_live_benchmark_key_00000000000000000000000000000001';
const BENCH_WEBHOOK_SECRET = 'whsec_benchmark_dust_secret_0123456789abcdef0123456789abcdef';
const KEY_HASH = crypto.createHash('sha256').update(BENCH_API_KEY).digest('hex');
const MAX_SKEW_MS = 5 * 60 * 1000;

const TOOL_CATALOG = [
  ['opportunities.list', 'read'], ['opportunities.get', 'read'], ['opportunity.update', 'write'],
  ['contacts.list', 'read'], ['contacts.get', 'read'], ['contacts.create', 'write'],
  ['tasks.create', 'write'], ['tasks.list', 'read'], ['tasks.update', 'write'],
  ['proposal.draft', 'read'], ['spotlight_ref', 'read'],
  ['leads.list', 'read'], ['leads.get', 'read'], ['leads.create', 'write'], ['leads.update', 'write'], ['leads.convert', 'write'],
  ['notes.list', 'read'], ['notes.create', 'write'], ['sales_toolkits_list', 'read'],
  ['crm_search_companies', 'read'], ['crm_create_deal', 'write'], ['crm_update_deal', 'write'], ['crm_enrich_company', 'write'],
  ['crm_list_activities', 'read'], ['crm_create_activity', 'write'], ['crm_generate_insights', 'read'],
  ['kam_list_accounts', 'read'], ['kam_list_initiatives', 'read'], ['kam_ingest_transcript', 'kam'],
  ['kam_propose_session_draft', 'kam'], ['kam_update_task_status', 'kam'], ['kam_get_kpis', 'read'],
  ['kam_read_prospections', 'read'], ['kam_log_prospection', 'kam'],
].map(([name, scope]) => ({
  name,
  description: `Polo PreSales MCP tool ${name} executing against Odoo 18.0 Community with strict company isolation.`,
  inputSchema: {
    type: 'object',
    properties: {
      id: { type: 'string', description: 'Record legacy_uuid or numeric Odoo ID' },
      search: { type: 'string', description: 'Optional search filter' },
      limit: { type: 'integer', description: 'Max results (default 25, max 200)' },
      dryRun: { type: 'boolean', description: 'Simulate execution without mutating Odoo' },
    },
  },
  annotations: { scope },
}));

const SERUM_POLICY = {
  enabled: true,
  registryMode: 'explicit_allowlist',
  allowedTools: new Set(TOOL_CATALOG.map((t) => t.name)),
  allowWriteTools: true,
  requireDryRunForWriteTools: false,
  allowKamStagingTools: true,
};

// Sliding-window rate limiter matching Go's per-key timestamp window
const rlWindows = new Map();
function checkRateLimit(key, limit, windowMs) {
  const now = Date.now();
  const cutoff = now - windowMs;
  let arr = rlWindows.get(key);
  if (!arr) {
    arr = [];
    rlWindows.set(key, arr);
  }
  let prune = 0;
  while (prune < arr.length && arr[prune] <= cutoff) prune++;
  if (prune > 0) arr.splice(0, prune);
  if (arr.length >= limit) return false;
  arr.push(now);
  return true;
}

function verifyApiKey(rawKey) {
  if (!rawKey) return false;
  const h = crypto.createHash('sha256').update(rawKey.trim()).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(h), Buffer.from(KEY_HASH));
}

function verifyDustHmac(rawBuf, sigHeader) {
  if (!sigHeader || !sigHeader.startsWith('sha256=')) return false;
  const provided = sigHeader.slice(7);
  const expected = crypto.createHmac('sha256', BENCH_WEBHOOK_SECRET).update(rawBuf).digest('hex');
  if (expected.length !== provided.length) return false;
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(provided));
}

function evaluateSerumTool(toolName, dryRun) {
  if (!SERUM_POLICY.enabled) return false;
  if (SERUM_POLICY.registryMode !== 'explicit_allowlist') return false;
  if (!SERUM_POLICY.allowedTools.has(toolName)) return false;
  return true;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.url === '/bench/ready') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
      return;
    }

    if (req.url === '/bench/webhook' && req.method === 'POST') {
      const apiKey = req.headers['x-api-key'];
      if (!verifyApiKey(Array.isArray(apiKey) ? apiKey[0] : apiKey)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end('{"error":"unauthorized"}');
        return;
      }
      if (!checkRateLimit('u:1:bench-key-1', 1_000_000, 60_000)) {
        res.writeHead(429, { 'Content-Type': 'application/json' });
        res.end('{"error":"rate_limited"}');
        return;
      }
      const rawBuf = await readBody(req);
      const tsMs = Number(req.headers['x-dust-timestamp']);
      if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > MAX_SKEW_MS) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end('{"error":"replay_window"}');
        return;
      }
      const sig = Array.isArray(req.headers['x-dust-signature'])
        ? req.headers['x-dust-signature'][0]
        : req.headers['x-dust-signature'];
      if (!verifyDustHmac(rawBuf, sig)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end('{"error":"invalid_signature"}');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
      return;
    }

    if (req.url === '/mcp' && req.method === 'POST') {
      const authHeader = req.headers['authorization'] || '';
      const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
      if (!verifyApiKey(token)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end('{"error":"unauthorized"}');
        return;
      }
      if (!checkRateLimit('mcp:min:' + KEY_HASH, 1_000_000, 60_000) || !checkRateLimit('mcp:hr:' + KEY_HASH, 10_000_000, 3_600_000)) {
        res.writeHead(429, { 'Content-Type': 'application/json' });
        res.end('{"error":"rate_limited"}');
        return;
      }
      if (!evaluateSerumTool('sales_toolkits_list', false)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end('{"error":"serum_denied"}');
        return;
      }
      const rawBuf = await readBody(req);
      const rpc = JSON.parse(rawBuf.toString('utf8'));
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        jsonrpc: '2.0',
        id: rpc.id ?? null,
        result: { tools: TOOL_CATALOG },
      }));
      return;
    }

    res.writeHead(404);
    res.end('not found');
  } catch (err) {
    res.writeHead(500);
    res.end(String(err));
  }
});

server.keepAliveTimeout = 65000;
server.listen(PORT, '127.0.0.1');
