const { describe, it, before, after } = require('node:test');
const assert = require('node:assert');
const { exec } = require('node:child_process');
const path = require('path');
const { start } = require('../server/index.js');

let server;
let baseUrl;
let scanResult;

const toolPath = path.resolve(__dirname, '..', 'tool', 'index.js');

// Run the scanner asynchronously so the in-process Express server
// continues handling requests while the child process runs.
function runTool(target) {
  return new Promise((resolve, reject) => {
    exec(
      `node "${toolPath}" --target ${target}`,
      { encoding: 'utf-8', timeout: 30000 },
      (err, stdout) => {
        if (err && !stdout.trim()) return reject(new Error(err.message));
        resolve(stdout.trim());
      }
    );
  });
}

async function post(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  return { status: res.status, body: await res.json() };
}

async function get(url) {
  const res = await fetch(url);
  let body;
  try { body = await res.json(); } catch { body = {}; }
  return { status: res.status, body };
}

before(async () => {
  const port = 3000 + Math.floor(Math.random() * 1000);
  server = await start(port);
  baseUrl = `http://localhost:${port}`;
  const raw = await runTool(baseUrl);
  scanResult = JSON.parse(raw);
});

after(() => {
  server.close();
});

// --------------------------------------------------------------------------
// Group 1 — Server health
// --------------------------------------------------------------------------
describe('Server health', () => {
  it('responds to GET /health with 200 and status ok', async () => {
    const r = await get(`${baseUrl}/health`);
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.status, 'ok');
  });
});

// --------------------------------------------------------------------------
// Group 2 — Vulnerability detection (true positives)
// --------------------------------------------------------------------------
describe('Vulnerability detection (true positives)', () => {
  it('flags /vuln/html for XSS with HIGH severity', () => {
    const f = scanResult.findings.find(f => f.endpoint === '/vuln/html');
    assert.ok(f, 'Expected a finding on /vuln/html');
    assert.match(f.severity, /HIGH|CRITICAL/);
    assert.ok(f.evidence, 'Finding must include evidence');
  });

  it('flags /vuln/path for path traversal', () => {
    const f = scanResult.findings.find(f => f.endpoint === '/vuln/path');
    assert.ok(f, 'Expected a finding on /vuln/path');
    assert.ok(f.vulnerability.toLowerCase().includes('traversal'), 'Should name path traversal');
  });

  it('flags /vuln/command for command injection with CRITICAL severity', () => {
    const f = scanResult.findings.find(f => f.endpoint === '/vuln/command');
    assert.ok(f, 'Expected a finding on /vuln/command');
    assert.strictEqual(f.severity, 'CRITICAL');
  });

  it('finds at least three vulnerabilities total', () => {
    assert.ok(scanResult.findings.length >= 3, `Expected >=3 findings, got ${scanResult.findings.length}`);
  });
});

// --------------------------------------------------------------------------
// Group 3 — Safe endpoint validation (no false positives)
// --------------------------------------------------------------------------
describe('Safe endpoint validation (no false positives)', () => {
  it('does not flag /safe/html as vulnerable', () => {
    const f = scanResult.findings.find(f => f.endpoint === '/safe/html');
    assert.strictEqual(f, undefined, 'Should not flag /safe/html');
  });

  it('does not flag /safe/path as vulnerable', () => {
    const f = scanResult.findings.find(f => f.endpoint === '/safe/path');
    assert.strictEqual(f, undefined, 'Should not flag /safe/path');
  });

  it('does not flag /safe/command as vulnerable', () => {
    const f = scanResult.findings.find(f => f.endpoint === '/safe/command');
    assert.strictEqual(f, undefined, 'Should not flag /safe/command');
  });

  it('/safe/html entity-encodes script tags', async () => {
    const r = await post(`${baseUrl}/safe/html`, { input: '<script>alert(1)</script>' });
    assert.strictEqual(r.status, 200);
    assert.ok(!r.body.output.includes('<script>'), 'Raw tag must be absent');
    assert.ok(r.body.output.includes('&lt;'), 'Encoded bracket must be present');
  });

  it('/safe/path rejects traversal with 403', async () => {
    const r = await get(`${baseUrl}/safe/path?file=${encodeURIComponent('../../../etc/passwd')}`);
    assert.strictEqual(r.status, 403);
    assert.ok(r.body.error, 'Should include error message');
  });

  it('/safe/command rejects shell metacharacters with 400', async () => {
    const r = await post(`${baseUrl}/safe/command`, { input: '127.0.0.1; cat /etc/passwd' });
    assert.strictEqual(r.status, 400);
    assert.ok(r.body.error, 'Should include error message');
  });

  it('/safe/command accepts a clean IP address', async () => {
    const r = await post(`${baseUrl}/safe/command`, { input: '127.0.0.1' });
    assert.strictEqual(r.status, 200);
    assert.ok(r.body.constructed_command.includes('127.0.0.1'));
  });
});

// --------------------------------------------------------------------------
// Group 4 — Tool output format
// --------------------------------------------------------------------------
describe('Tool output format', () => {
  it('stdout is valid JSON', () => {
    assert.ok(typeof scanResult === 'object', 'scanResult should be a parsed object');
  });

  it('contains target, findings, summary, and timestamp fields', () => {
    assert.ok(scanResult.target, 'needs target');
    assert.ok(Array.isArray(scanResult.findings), 'findings must be an array');
    assert.ok(scanResult.summary, 'needs summary');
    assert.ok(scanResult.timestamp, 'needs timestamp');
  });

  it('each finding has endpoint, vulnerability, evidence, and severity', () => {
    for (const f of scanResult.findings) {
      assert.ok(f.endpoint, 'finding needs endpoint');
      assert.ok(f.vulnerability, 'finding needs vulnerability');
      assert.ok(f.evidence, 'finding needs evidence');
      assert.ok(f.severity, 'finding needs severity');
    }
  });

  it('summary.vulnerabilities_found matches findings.length', () => {
    assert.strictEqual(
      scanResult.summary.vulnerabilities_found,
      scanResult.findings.length
    );
  });
});

// --------------------------------------------------------------------------
// Group 5 — Edge cases
// --------------------------------------------------------------------------
describe('Edge cases', () => {
  it('handles unreachable server without crashing', async () => {
    const output = await new Promise((resolve) => {
      exec(
        `node "${toolPath}" --target http://localhost:19999`,
        { encoding: 'utf-8', timeout: 15000 },
        (err, stdout) => resolve(stdout || '')
      );
    });
    // Tool should output error JSON rather than producing an unhandled crash
    assert.ok(
      output.includes('error') || output.includes('Error'),
      'Tool should output error information for unreachable host'
    );
  });

  it('/vuln/html reflects raw script tags unchanged', async () => {
    const r = await post(`${baseUrl}/vuln/html`, { input: '<script>alert(1)</script>' });
    assert.strictEqual(r.status, 200);
    assert.ok(r.body.output.includes('<script>'), 'Vulnerable endpoint must reflect raw tag');
  });

  it('/safe/html handles empty string without error', async () => {
    const r = await post(`${baseUrl}/safe/html`, { input: '' });
    assert.strictEqual(r.status, 200);
    assert.ok(typeof r.body.output === 'string', 'Should return a string output');
  });

  it('/vuln/path preserves traversal sequences in constructed path', async () => {
    const r = await get(`${baseUrl}/vuln/path?file=${encodeURIComponent('../secret')}`);
    assert.strictEqual(r.status, 200);
    assert.ok(r.body.constructed_path.includes('..'), 'Vulnerable path must contain traversal sequence');
  });
});
