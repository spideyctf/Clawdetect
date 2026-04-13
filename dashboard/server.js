#!/usr/bin/env node
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { URL } = require('url');

const PORT = Number(process.env.DASHBOARD_PORT || 18800);
const HOST = process.env.DASHBOARD_HOST || '127.0.0.1';
const HOME = process.env.HOME || os.homedir();
const OPENCLAW = process.env.OPENCLAW_HOME || path.join(HOME, '.openclaw');
const LOGS = path.join(OPENCLAW, 'logs');
const SKILLS_DIR = path.join(OPENCLAW, 'workspace', 'skills');
const IOC_DIR = path.resolve(__dirname, '..', 'ioc');
const PUBLIC_ASSETS = path.join(__dirname, 'public', 'assets');
const startTime = Date.now();

const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'",
};

function sendJson(res, body, status = 200) {
  res.writeHead(status, { ...SEC_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body, null, 2));
}

function sendText(res, body, status = 200, type = 'text/plain; charset=utf-8') {
  res.writeHead(status, { ...SEC_HEADERS, 'Content-Type': type });
  res.end(body);
}

function readUtf8(filePath) {
  try {
    return fs.readFileSync(filePath, 'utf-8');
  } catch {
    return null;
  }
}

function filePerm(filePath) {
  try {
    return `0${(fs.statSync(filePath).mode & 0o777).toString(8)}`;
  } catch {
    return null;
  }
}

function parseScanLog(content) {
  if (!content) return [];
  const parts = content.split(/OPENCLAW SECURITY SCAN - /).filter(Boolean);
  const scans = [];

  for (const part of parts) {
    const lines = part.split(/\r?\n/);
    const timestamp = (lines[0] || '').trim();
    if (!/^\d{4}-\d{2}-\d{2}T/.test(timestamp)) continue;

    const checks = [];
    let current = null;
    let status = 'UNKNOWN';

    for (const line of lines) {
      const checkMatch = line.match(/^\[(\d+)\/(\d+)\]\s+(.+)/);
      if (checkMatch) {
        if (current) checks.push(current);
        current = {
          number: Number(checkMatch[1]),
          total: Number(checkMatch[2]),
          name: checkMatch[3].replace(/\.\.\.$/, '').trim(),
          status: 'UNKNOWN',
          detail: '',
        };
        continue;
      }

      if (line.startsWith('STATUS:')) status = line.replace('STATUS:', '').trim();

      if (current) {
        if (line.startsWith('CRITICAL:')) {
          current.status = 'CRITICAL';
          current.detail = line.replace('CRITICAL:', '').trim();
        } else if (line.startsWith('WARNING:')) {
          current.status = 'WARNING';
          current.detail = line.replace('WARNING:', '').trim();
        } else if (line.startsWith('CLEAN:')) {
          current.status = 'CLEAN';
          current.detail = line.replace('CLEAN:', '').trim();
        } else if (line.startsWith('INFO:')) {
          current.status = 'INFO';
          current.detail = line.replace('INFO:', '').trim();
        }
      }
    }

    if (current) checks.push(current);

    const counts = checks.reduce((acc, c) => {
      if (c.status === 'CRITICAL') acc.critical += 1;
      else if (c.status === 'WARNING') acc.warnings += 1;
      else if (c.status === 'CLEAN') acc.clean += 1;
      return acc;
    }, { critical: 0, warnings: 0, clean: 0 });

    scans.push({ timestamp, status, ...counts, checks });
  }

  return scans.slice(-50);
}

function countIoc(fileName) {
  const content = readUtf8(path.join(IOC_DIR, fileName));
  if (!content) return 0;
  return content.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#')).length;
}

function getIocStats() {
  return {
    c2_ips: countIoc('c2-ips.txt'),
    malicious_domains: countIoc('malicious-domains.txt'),
    file_hashes: countIoc('file-hashes.txt'),
    malicious_publishers: countIoc('malicious-publishers.txt'),
    malicious_skill_patterns: countIoc('malicious-skill-patterns.txt'),
    last_update: (readUtf8(path.join(IOC_DIR, '.last-update')) || 'unknown').trim(),
  };
}

function getSkills() {
  try {
    const dirs = fs.readdirSync(SKILLS_DIR, { withFileTypes: true }).filter((d) => d.isDirectory());
    return dirs.map((d) => {
      const skillMd = readUtf8(path.join(SKILLS_DIR, d.name, 'SKILL.md')) || '';
      const nameMatch = skillMd.match(/^name:\s*(.+)$/m);
      const versionMatch = skillMd.match(/^version:\s*(.+)$/m);
      return {
        dir: d.name,
        name: nameMatch ? nameMatch[1].trim() : d.name,
        version: versionMatch ? versionMatch[1].trim() : 'unknown',
      };
    });
  } catch {
    return [];
  }
}

function computeOverview() {
  const scans = parseScanLog(readUtf8(path.join(LOGS, 'security-scan.log')) || '');
  const lastScan = scans.length ? scans[scans.length - 1] : null;
  const skills = getSkills();

  const gateway = {
    installed: false,
    version: 'unknown',
    running: false,
    bind: HOST,
    auth: 'unknown',
    elevated: 'unknown',
    deny: 'unknown',
  };

  const sensitivePermissions = {
    openclaw_json: filePerm(path.join(OPENCLAW, 'openclaw.json')),
    auth_profiles: filePerm(path.join(OPENCLAW, 'agents', 'main', 'agent', 'auth-profiles.json')),
  };

  const ioc = getIocStats();
  const auditPath = path.join(LOGS, 'audit.log');
  const auditSize = fs.existsSync(auditPath) ? `${Math.ceil(fs.statSync(auditPath).size / 1024)} KB` : 'none';

  let riskPoints = 0;
  if (lastScan && /COMPROMISED|CRITICAL/i.test(lastScan.status)) riskPoints += 25;
  if (lastScan && /WARN/i.test(lastScan.status)) riskPoints += 10;
  if (sensitivePermissions.openclaw_json && sensitivePermissions.openclaw_json !== '0600') riskPoints += 10;
  if (sensitivePermissions.auth_profiles && sensitivePermissions.auth_profiles !== '0600') riskPoints += 10;

  let riskLevel = 'LOW';
  if (riskPoints >= 60) riskLevel = 'HIGH';
  else if (riskPoints >= 30) riskLevel = 'MEDIUM';

  return {
    timestamp: new Date().toISOString(),
    uptime_ms: Date.now() - startTime,
    risk_points: riskPoints,
    risk_level: riskLevel,
    skill_count: skills.length,
    skills,
    ioc,
    gateway,
    sensitive_permissions: sensitivePermissions,
    environment: {
      listening_count: null,
      audit_log_size: auditSize,
      schedule: process.platform === 'win32' ? 'n/a' : 'not-set',
      skill_count: skills.length,
    },
    last_scan: lastScan,
    scan_history: scans,
    help: {
      scan: './scripts/scan.sh',
      remediate: './scripts/remediate.sh',
      network: './scripts/network-check.sh',
      clawhub: './scripts/clawhub-scan.sh',
      update_ioc: './scripts/update-ioc.sh',
    },
  };
}

function serveAsset(pathname, res) {
  const rel = pathname.replace(/^\/assets\//, '');
  const full = path.normalize(path.join(PUBLIC_ASSETS, rel));
  if (!full.startsWith(PUBLIC_ASSETS)) {
    sendJson(res, { error: 'Forbidden' }, 403);
    return true;
  }
  if (!fs.existsSync(full) || !fs.statSync(full).isFile()) return false;

  let contentType = 'application/octet-stream';
  if (full.endsWith('.css')) contentType = 'text/css; charset=utf-8';
  else if (full.endsWith('.js')) contentType = 'application/javascript; charset=utf-8';

  sendText(res, fs.readFileSync(full), 200, contentType);
  return true;
}

function route(req, res) {
  if (req.method !== 'GET') return sendJson(res, { error: 'Method not allowed' }, 405);

  const url = new URL(req.url, `http://${req.headers.host || `${HOST}:${PORT}`}`);
  const pathname = url.pathname;
  const normalizedPath = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;

  if (normalizedPath.startsWith('/assets/')) {
    if (!serveAsset(pathname, res)) sendJson(res, { error: 'Not found' }, 404);
    return;
  }

  if (normalizedPath === '/' || normalizedPath === '/dashboard') {
    const html = readUtf8(path.join(__dirname, 'index.html'));
    if (!html) return sendText(res, 'index.html not found', 500);
    return sendText(res, html, 200, 'text/html; charset=utf-8');
  }

  if (normalizedPath === '/about' || normalizedPath === '/about.html' || normalizedPath === '/how-it-works') {
    const html = readUtf8(path.join(__dirname, 'about.html'));
    if (!html) return sendText(res, 'about.html not found', 500);
    return sendText(res, html, 200, 'text/html; charset=utf-8');
  }

  if (normalizedPath === '/api/overview') return sendJson(res, computeOverview());

  // Compatibility endpoints.
  if (normalizedPath === '/api/scan') {
    const o = computeOverview();
    return sendJson(res, { latest: o.last_scan, history: o.scan_history });
  }
  if (normalizedPath === '/api/logs/scan') return sendJson(res, { entries: computeOverview().scan_history });
  if (normalizedPath === '/api/ioc') return sendJson(res, computeOverview().ioc);
  if (normalizedPath === '/api/skills') return sendJson(res, { skills: computeOverview().skills });
  if (normalizedPath === '/api/config') return sendJson(res, { sensitive_permissions: computeOverview().sensitive_permissions });
  if (normalizedPath === '/api/status') {
    const o = computeOverview();
    return sendJson(res, {
      uptime: o.uptime_ms,
      lastScan: o.last_scan ? o.last_scan.timestamp : null,
      lastScanStatus: o.last_scan ? o.last_scan.status : null,
      gatewayBind: o.gateway.bind,
      gatewaySecure: true,
      cronActive: false,
      ioc: o.ioc,
      skillCount: o.skill_count,
    });
  }
  if (normalizedPath === '/api/help') return sendJson(res, { message: 'Dashboard is read-only.', commands: computeOverview().help });
  if (normalizedPath === '/api/logs/cron') return sendJson(res, { entries: [] });
  if (normalizedPath === '/api/logs/remediation') return sendJson(res, { entries: [] });

  return sendJson(res, { error: 'Not found' }, 404);
}

const server = http.createServer((req, res) => {
  try {
    route(req, res);
  } catch (err) {
    sendJson(res, { error: 'Internal server error', detail: String(err && err.message ? err.message : err) }, 500);
  }
});

server.listen(PORT, HOST, () => {
  console.log(`ClawDetect Dashboard v2 running at http://${HOST}:${PORT}`);
  console.log('Read-only mode enabled.');
});
