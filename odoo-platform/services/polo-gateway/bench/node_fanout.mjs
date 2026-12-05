import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';

const sinkURL = process.argv[2];
const total = Number(process.argv[3] || 5000);
const concurrency = Number(process.argv[4] || 64);

if (!sinkURL) {
  console.error('Usage: node node_fanout.mjs <sinkURL> [total] [concurrency]');
  process.exit(1);
}

const parsedSink = new URL(sinkURL);
const agent = new http.Agent({ keepAlive: true, maxSockets: concurrency, maxFreeSockets: concurrency });
const payload = Buffer.from(
  '{"event":"opportunity.stage_changed","companyId":"org-bench-1","opportunityId":"opp-99","stage":"closed_won","valueMicros":250000000000}',
  'utf8',
);
const secret = 'whsec_outbound_fanout_secret_0123456789abcdef';
const publicCheckURL = 'https://hooks.partner.example.com/polo/events';

function isBlockedIP(ip) {
  if (!ip) return true;
  if (ip === '::1' || ip === '::' || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80:')) return true;
  const v4 = ip.startsWith('::ffff:') ? ip.slice(7) : ip;
  if (net.isIPv4(v4)) {
    const [a, b] = v4.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  return false;
}

function validateWebhookURL(raw) {
  const u = new URL(raw);
  if (u.protocol !== 'https:' || u.username || u.password) return false;
  const host = u.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal')) return false;
  if (net.isIP(host) && isBlockedIP(host)) return false;
  return true;
}

function signOutbound(ts, buf) {
  const h = crypto.createHmac('sha256', secret).update(`${ts}.`).update(buf).digest('hex');
  return `t=${ts},v1=${h}`;
}

function postOnce(sig) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: parsedSink.hostname,
        port: parsedSink.port,
        path: parsedSink.pathname,
        method: 'POST',
        agent,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': payload.length,
          'X-Polo-Event': 'opportunity.stage_changed',
          'X-Polo-Signature': sig,
        },
      },
      (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      },
    );
    req.on('error', reject);
    req.end(payload);
  });
}

function readSelfPeakRSSMB() {
  try {
    const txt = fs.readFileSync('/proc/self/status', 'utf8');
    for (const line of txt.split('\n')) {
      if (line.startsWith('VmHWM:')) {
        const kb = Number(line.trim().split(/\s+/)[1]);
        return Math.round((kb / 1024) * 100) / 100;
      }
    }
  } catch {
    return 0;
  }
  return 0;
}

async function main() {
  // Warmup 200
  for (let i = 0; i < 200; i++) {
    await postOnce(signOutbound(Math.floor(Date.now() / 1000), payload));
  }

  let next = 0;
  let ok = 0;
  let errors = 0;
  let ssrfValidated = 0;

  const t0 = process.hrtime.bigint();
  const workers = Array.from({ length: concurrency }, async () => {
    while (true) {
      const idx = next++;
      if (idx >= total) break;
      if (!validateWebhookURL(publicCheckURL) || isBlockedIP('93.184.216.34') || !isBlockedIP('169.254.169.254')) {
        errors++;
        continue;
      }
      ssrfValidated++;
      const sig = signOutbound(Math.floor(Date.now() / 1000), payload);
      try {
        const status = await postOnce(sig);
        if (status >= 200 && status < 300) ok++;
        else errors++;
      } catch {
        errors++;
      }
    }
  });
  await Promise.all(workers);
  const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
  agent.destroy();

  console.log(JSON.stringify({
    total_requests: total,
    ok,
    errors,
    ssrf_validated: ssrfValidated,
    elapsed_ms: Math.round(elapsedMs * 1000) / 1000,
    ops_per_sec: Math.round((ok / (elapsedMs / 1000)) * 10) / 10,
    peak_rss_mb: readSelfPeakRSSMB(),
  }));
}

main();
