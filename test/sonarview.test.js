'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseSastConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/sonarview');
const { SastViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLES = path.join(__dirname, '..', 'samples');

test('parses sonar-project.properties with security and exclusion findings', () => {
  const buf = fs.readFileSync(path.join(SAMPLES, 'sonar-project.properties'));
  const parsed = parseSastConfig(buf, 'sonar-project.properties');
  assert.equal(parsed.meta.format, 'SonarQube Project Config');
  assert.ok(parsed.rows.length >= 8);
  const rules = parsed.findings.map((f) => f.rule);
  assert.ok(rules.includes('HARDCODED_TOKEN'));
  assert.ok(rules.includes('INSECURE_HOST_URL'));
  assert.ok(rules.includes('BROAD_EXCLUSION'));
  assert.ok(rules.includes('QUALITY_GATE_SKIP'));
});

test('parses .semgrep.yml rules, exclusions and low-severity CWE warning', () => {
  const buf = fs.readFileSync(path.join(SAMPLES, '.semgrep.yml'));
  const parsed = parseSastConfig(buf, '.semgrep.yml');
  assert.equal(parsed.meta.format, 'Semgrep Rule Config');
  assert.equal(parsed.ruleItems.length, 2);
  const rules = parsed.findings.map((f) => f.rule);
  assert.ok(rules.includes('SEMGREP_LOW_SEVERITY_HIGH_CWE'));
  assert.ok(rules.includes('BROAD_EXCLUSION'));
});

test('parses .snyk wildcard ignore and missing expiry', () => {
  const snyk = [
    'version: v1.25.0',
    'ignore:',
    '  SNYK-JS-LODASH-567746:',
    '    - "*":',
    '        reason: Temporary waiver',
  ].join('\n');
  const parsed = parseSastConfig(snyk, '.snyk');
  assert.equal(parsed.meta.format, 'Snyk Policy Config');
  const rules = parsed.findings.map((f) => f.rule);
  assert.ok(rules.includes('SNYK_WILDCARD_IGNORE'));
  assert.ok(rules.includes('SNYK_IGNORE_NO_EXPIRY'));
});

test('parses codeql-config.yml queries and disable-default-queries', () => {
  const yml = [
    'name: "Acme CodeQL"',
    'disable-default-queries: true',
    'queries:',
    '  - uses: security-extended',
    'paths-ignore:',
    '  - src/**',
  ].join('\n');
  const parsed = parseSastConfig(yml, 'codeql-config.yml');
  assert.equal(parsed.meta.format, 'CodeQL Config');
  assert.equal(parsed.ruleItems.length, 1);
  assert.ok(parsed.findings.some((f) => f.rule === 'QUALITY_GATE_SKIP'));
  assert.ok(parsed.findings.some((f) => f.rule === 'BROAD_EXCLUSION'));
});

test('view model filters, paginates and builds markdown/csv outputs', () => {
  const buf = fs.readFileSync(path.join(SAMPLES, 'sonar-project.properties'));
  const parsed = parseSastConfig(buf, 'sonar-project.properties');
  const vm = new SastViewModel(parsed, 'sonar-project.properties', buf.length);
  assert.ok(vm.summary().rowCount > 0);
  const fCount = vm.setFilter({ kind: 'findings', text: '' });
  assert.ok(fCount >= 3);
  assert.ok(vm.detail(1));
  const audit = buildAuditMarkdown([{ fileName: 'sonar-project.properties', parsed }]);
  assert.ok(audit.includes('HARDCODED_TOKEN'));
  const csv = buildInventoryCsv(parsed);
  assert.ok(csv.includes('sonar.projectKey'));
  const invMd = buildInventoryMarkdown(parsed, 'sonar-project.properties');
  assert.ok(invMd.includes('# SAST Config Inventory'));
  const diff = buildDiffMarkdown('a', parsed, 'b', parseSastConfig('sonar.projectKey=other\n', 'sonar-project.properties'));
  assert.ok(diff.includes('SAST Config Diff'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'sonar-project.properties', nonce: 'abc123' });
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(csp('vscode-webview://test', 'abc123').includes("script-src 'nonce-abc123'"));
});
