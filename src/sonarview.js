'use strict';
// Offline static parser & auditor for sonar-project.properties, .semgrep.yml, .snyk and codeql-config.yml.
// Zero network, zero subprocesses, zero cloud calls.

function detectFormat(fileName, text) {
  const base = String(fileName || '').toLowerCase();
  if (base === 'sonar-project.properties' || base.endsWith('.properties')) return 'SonarQube Project Config';
  if (base === '.snyk') return 'Snyk Policy Config';
  if (base.includes('codeql')) return 'CodeQL Config';
  if (base.includes('semgrep')) return 'Semgrep Rule Config';
  if (/^\s*sonar\./m.test(text)) return 'SonarQube Project Config';
  if (/^\s*rules\s*:/m.test(text) && /pattern/m.test(text)) return 'Semgrep Rule Config';
  if (/^\s*ignore\s*:/m.test(text) && /expires\s*:/m.test(text)) return 'Snyk Policy Config';
  if (/^\s*queries\s*:/m.test(text) || /paths-ignore\s*:/m.test(text)) return 'CodeQL Config';
  return 'SAST Scanner Config';
}

function isBroadExclusion(val) {
  const parts = String(val || '').split(',').map((s) => s.trim()).filter(Boolean);
  for (const p of parts) {
    if (/^\*\*(\/\*)?$/.test(p) || /^\*$/.test(p)) return true;
    if (/^(src|app|lib|pkg|internal|services)\/\*\*$/.test(p)) return true;
    if (/^\*\*\/\*\.(js|ts|tsx|jsx|py|go|java|rb|php|cs|rs|c|cpp)$/i.test(p)) return true;
  }
  return false;
}

function parseSonarProperties(lines, ctx) {
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('!')) continue;
    const eq = trimmed.indexOf('=');
    if (eq < 1) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim();
    const lineNo = i + 1;
    const rowFindings = [];

    const isExcl = /exclusion|ignore/i.test(key);
    const isAuth = /^sonar\.(login|token|password|jdbc\.password)$/i.test(key);
    const isHost = /^sonar\.host\.url$/i.test(key);
    const isGate = /^sonar\.qualitygate\.wait$/i.test(key);
    const kind = isExcl ? 'exclusion' : (isAuth || isHost || isGate ? 'hygiene' : 'setting');
    const badge = isExcl ? 'EXCLUSION' : (isAuth ? 'SECRET' : (isHost ? 'HOST' : 'PROPERTY'));
    let status = 'ok';

    if (isAuth && val && !/^\$\{?[A-Z0-9_]+\}?$/i.test(val) && !/^<.*>$/.test(val)) {
      const f = { line: lineNo, severity: 'error', rule: 'HARDCODED_TOKEN', target: key, message: `Hardcoded credential in ${key}; inject via CI secret or SONAR_TOKEN environment variable.` };
      ctx.findings.push(f);
      rowFindings.push(f);
      status = 'error';
      ctx.hygieneItems.push({ line: lineNo, check: 'Credential Hygiene', target: key, status: 'error', detail: f.message });
    }
    if (isHost) {
      if (/^http:\/\/(?!localhost\b|127\.0\.0\.1\b)/i.test(val)) {
        const f = { line: lineNo, severity: 'error', rule: 'INSECURE_HOST_URL', target: key, message: `Plaintext http:// SonarQube endpoint (${val}); use https:// to protect tokens and source metadata.` };
        ctx.findings.push(f);
        rowFindings.push(f);
        status = 'error';
        ctx.hygieneItems.push({ line: lineNo, check: 'Transport TLS', target: key, status: 'error', detail: f.message });
      } else {
        ctx.hygieneItems.push({ line: lineNo, check: 'Transport TLS', target: key, status: 'ok', detail: `Endpoint uses secure or local URL (${val}).` });
      }
    }
    if (isGate) {
      if (/^(false|0|no)$/i.test(val)) {
        const f = { line: lineNo, severity: 'warning', rule: 'QUALITY_GATE_SKIP', target: key, message: 'sonar.qualitygate.wait is false; CI builds will pass even when the Quality Gate fails.' };
        ctx.findings.push(f);
        rowFindings.push(f);
        status = 'warning';
        ctx.hygieneItems.push({ line: lineNo, check: 'Quality Gate Enforcement', target: key, status: 'warning', detail: f.message });
      } else {
        ctx.hygieneItems.push({ line: lineNo, check: 'Quality Gate Enforcement', target: key, status: 'ok', detail: 'Quality Gate wait is enabled.' });
      }
    }
    if (isExcl) {
      if (isBroadExclusion(val)) {
        const f = { line: lineNo, severity: 'error', rule: 'BROAD_EXCLUSION', target: key, message: `Broad exclusion pattern "${val}" hides production source code from static analysis.` };
        ctx.findings.push(f);
        rowFindings.push(f);
        status = 'error';
      }
      ctx.exclusionItems.push({ line: lineNo, group: 'SonarQube', name: key, pattern: val, status, detail: status === 'error' ? 'Overly broad scan exclusion' : 'Scoped exclusion' });
    }

    ctx.rows.push({
      index: ctx.rows.length + 1,
      line: lineNo,
      name: key,
      scope: key.split('.').slice(0, 2).join('.'),
      kind,
      value: isAuth && val ? '*** (redacted literal)' : val,
      security: status,
      badge,
      risk: status,
      errorCount: rowFindings.filter((x) => x.severity === 'error').length,
      warningCount: rowFindings.filter((x) => x.severity === 'warning').length,
      findings: rowFindings,
      raw,
      attrs: { key, value: isAuth && val ? '***' : val, category: kind },
    });
  }
}

function parseSemgrepYaml(lines, ctx) {
  let cur = null;
  const flush = () => {
    if (!cur) return;
    const rowFindings = [];
    let status = 'ok';
    const hasPattern = cur.hasPattern;
    if (!hasPattern) {
      const f = { line: cur.line, severity: 'error', rule: 'SEMGREP_EMPTY_PATTERN', target: cur.id, message: `Rule "${cur.id}" has no pattern, patterns, pattern-either or pattern-regex clause.` };
      ctx.findings.push(f);
      rowFindings.push(f);
      status = 'error';
    }
    const highRiskMeta = /(cwe-(78|79|89|94|287|306|502|798|918)|injection|sqli|xss|ssrf|rce|auth)/i.test(`${cur.id} ${cur.meta} ${cur.message}`);
    if (highRiskMeta && /^INFO$/i.test(cur.severity)) {
      const f = { line: cur.line, severity: 'warning', rule: 'SEMGREP_LOW_SEVERITY_HIGH_CWE', target: cur.id, message: `High-impact security rule "${cur.id}" is downgraded to severity INFO.` };
      ctx.findings.push(f);
      rowFindings.push(f);
      if (status === 'ok') status = 'warning';
      ctx.hygieneItems.push({ line: cur.line, check: 'Severity Alignment', target: cur.id, status: 'warning', detail: f.message });
    }
    if (cur.excludes.length) {
      for (const ex of cur.excludes) {
        const broad = isBroadExclusion(ex);
        const exStatus = broad ? 'error' : 'ok';
        if (broad) {
          const f = { line: cur.line, severity: 'error', rule: 'BROAD_EXCLUSION', target: cur.id, message: `Rule "${cur.id}" excludes broad path "${ex}".` };
          ctx.findings.push(f);
          rowFindings.push(f);
          status = 'error';
        }
        ctx.exclusionItems.push({ line: cur.line, group: 'Semgrep paths.exclude', name: cur.id, pattern: ex, status: exStatus, detail: broad ? 'Overly broad rule exclusion' : 'Rule path exclusion' });
      }
    }
    ctx.ruleItems.push({
      line: cur.line,
      scope: cur.languages || 'generic',
      name: cur.id,
      severity: cur.severity || 'WARNING',
      source: 'Semgrep',
      status,
      detail: cur.message || 'Custom Semgrep rule',
    });
    ctx.rows.push({
      index: ctx.rows.length + 1,
      line: cur.line,
      name: cur.id,
      scope: cur.languages || 'generic',
      kind: 'rule',
      value: `${cur.severity || 'WARNING'}${cur.message ? ' — ' + cur.message.slice(0, 72) : ''}`,
      security: status,
      badge: (cur.severity || 'RULE').toUpperCase(),
      risk: status,
      errorCount: rowFindings.filter((x) => x.severity === 'error').length,
      warningCount: rowFindings.filter((x) => x.severity === 'warning').length,
      findings: rowFindings,
      raw: cur.rawLines.join('\n'),
      attrs: { id: cur.id, severity: cur.severity || 'WARNING', languages: cur.languages || 'generic', excludes: cur.excludes.join(', ') || 'none' },
    });
    cur = null;
  };

  let inExclude = false;
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    const idM = raw.match(/^\s*-\s+id\s*:\s*["']?([^"'\s#]+)["']?/);
    if (idM) {
      flush();
      cur = { line: lineNo, id: idM[1], severity: 'WARNING', languages: '', message: '', meta: '', hasPattern: false, excludes: [], rawLines: [raw] };
      inExclude = false;
      continue;
    }
    if (!cur) continue;
    cur.rawLines.push(raw);
    if (/^\s+exclude\s*:\s*$/.test(raw)) { inExclude = true; continue; }
    if (inExclude) {
      const exM = raw.match(/^\s+-\s+["']?([^"'#]+?)["']?\s*$/);
      if (exM) { cur.excludes.push(exM[1].trim()); continue; }
      if (/^\s+[a-zA-Z0-9_-]+\s*:/.test(raw)) inExclude = false;
    }
    const sevM = raw.match(/^\s+severity\s*:\s*["']?([A-Za-z]+)["']?/);
    if (sevM) cur.severity = sevM[1].toUpperCase();
    const langM = raw.match(/^\s+languages\s*:\s*\[([^\]]+)\]/);
    if (langM) cur.languages = langM[1].replace(/["'\s]/g, '');
    const msgM = raw.match(/^\s+message\s*:\s*["']?(.+?)["']?\s*$/);
    if (msgM && msgM[1] !== '>' && msgM[1] !== '|') cur.message = msgM[1];
    if (/^\s+(pattern|patterns|pattern-either|pattern-regex|pattern-sources)\s*:/.test(raw)) cur.hasPattern = true;
    if (/(cwe|owasp|category|confidence)/i.test(raw)) cur.meta += ' ' + raw.trim();
  }
  flush();
}

function parseSnykPolicy(lines, ctx) {
  let section = '';
  let curVuln = null;
  const flushVuln = () => {
    if (!curVuln) return;
    const rowFindings = [];
    let status = 'ok';
    if (curVuln.wildcard) {
      const f = { line: curVuln.line, severity: 'error', rule: 'SNYK_WILDCARD_IGNORE', target: curVuln.id, message: `Snyk ignore "${curVuln.id}" uses wildcard "*" path, suppressing all occurrences.` };
      ctx.findings.push(f);
      rowFindings.push(f);
      status = 'error';
    }
    if (!curVuln.expires) {
      const f = { line: curVuln.line, severity: 'warning', rule: 'SNYK_IGNORE_NO_EXPIRY', target: curVuln.id, message: `Snyk ignore "${curVuln.id}" has no expires timestamp; ignored vulnerabilities should time-box.` };
      ctx.findings.push(f);
      rowFindings.push(f);
      if (status === 'ok') status = 'warning';
      ctx.hygieneItems.push({ line: curVuln.line, check: 'Snyk Ignore Expiry', target: curVuln.id, status: 'warning', detail: f.message });
    }
    ctx.exclusionItems.push({ line: curVuln.line, group: 'Snyk ignore', name: curVuln.id, pattern: curVuln.path || '*', status, detail: curVuln.reason || 'No reason provided' });
    ctx.rows.push({
      index: ctx.rows.length + 1,
      line: curVuln.line,
      name: curVuln.id,
      scope: section || 'ignore',
      kind: 'exclusion',
      value: `${curVuln.path || '*'} (${curVuln.expires || 'no expiry'})`,
      security: status,
      badge: 'IGNORE',
      risk: status,
      errorCount: rowFindings.filter((x) => x.severity === 'error').length,
      warningCount: rowFindings.filter((x) => x.severity === 'warning').length,
      findings: rowFindings,
      raw: curVuln.rawLines.join('\n'),
      attrs: { vulnerability: curVuln.id, path: curVuln.path || '*', reason: curVuln.reason || 'none', expires: curVuln.expires || 'none' },
    });
    curVuln = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    if (/^(ignore|patch|exclude)\s*:/.test(raw)) {
      flushVuln();
      section = raw.split(':')[0].trim();
      continue;
    }
    const vM = raw.match(/^\s{2}((?:SNYK|npm|CWE|CVE)-[A-Za-z0-9_-]+|[A-Za-z0-9:_-]+)\s*:\s*$/);
    if (section === 'ignore' && vM) {
      flushVuln();
      curVuln = { line: lineNo, id: vM[1], path: '', reason: '', expires: '', wildcard: false, rawLines: [raw] };
      continue;
    }
    if (curVuln) {
      curVuln.rawLines.push(raw);
      const pM = raw.match(/^\s+-\s+["']?([^"':]+?)["']?\s*:\s*$/);
      if (pM) {
        curVuln.path = pM[1].trim();
        if (curVuln.path === '*') curVuln.wildcard = true;
      }
      const rM = raw.match(/^\s+reason\s*:\s*["']?(.+?)["']?\s*$/);
      if (rM) curVuln.reason = rM[1].trim();
      const eM = raw.match(/^\s+expires\s*:\s*["']?(.+?)["']?\s*$/);
      if (eM) curVuln.expires = eM[1].trim();
    } else if (section === 'exclude') {
      const exM = raw.match(/^\s+-\s+["']?([^"'#]+?)["']?\s*$/);
      if (exM) {
        const pat = exM[1].trim();
        const broad = isBroadExclusion(pat);
        const rowFindings = [];
        let status = 'ok';
        if (broad) {
          const f = { line: lineNo, severity: 'error', rule: 'BROAD_EXCLUSION', target: 'exclude', message: `Snyk exclude pattern "${pat}" hides production code.` };
          ctx.findings.push(f);
          rowFindings.push(f);
          status = 'error';
        }
        ctx.exclusionItems.push({ line: lineNo, group: 'Snyk exclude', name: 'exclude', pattern: pat, status, detail: broad ? 'Broad code exclusion' : 'Scoped exclusion' });
        ctx.rows.push({
          index: ctx.rows.length + 1, line: lineNo, name: 'exclude', scope: 'snyk', kind: 'exclusion',
          value: pat, security: status, badge: 'EXCLUDE', risk: status,
          errorCount: rowFindings.length, warningCount: 0, findings: rowFindings, raw, attrs: { pattern: pat },
        });
      }
    }
  }
  flushVuln();
}

function parseCodeqlConfig(lines, ctx) {
  let section = '';
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const lineNo = i + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const secM = raw.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
    if (secM) {
      section = secM[1];
      const val = secM[2].trim();
      if (section === 'disable-default-queries' && /^true$/i.test(val)) {
        const f = { line: lineNo, severity: 'warning', rule: 'QUALITY_GATE_SKIP', target: section, message: 'disable-default-queries is true; default CodeQL security suites are turned off.' };
        ctx.findings.push(f);
        ctx.hygieneItems.push({ line: lineNo, check: 'Default Queries', target: section, status: 'warning', detail: f.message });
        ctx.rows.push({
          index: ctx.rows.length + 1, line: lineNo, name: section, scope: 'codeql', kind: 'hygiene',
          value: val, security: 'warning', badge: 'HYGIENE', risk: 'warning',
          errorCount: 0, warningCount: 1, findings: [f], raw, attrs: { key: section, value: val },
        });
      } else if (val) {
        ctx.rows.push({
          index: ctx.rows.length + 1, line: lineNo, name: section, scope: 'codeql', kind: 'setting',
          value: val.replace(/^["']|["']$/g, ''), security: 'ok', badge: 'CONFIG', risk: 'ok',
          errorCount: 0, warningCount: 0, findings: [], raw, attrs: { key: section, value: val },
        });
      }
      continue;
    }
    const itemM = raw.match(/^\s+-\s+(?:uses\s*:\s*)?["']?([^"'#]+?)["']?\s*$/);
    if (itemM) {
      const val = itemM[1].trim();
      if (section === 'paths-ignore') {
        const broad = isBroadExclusion(val);
        const rowFindings = [];
        let status = 'ok';
        if (broad) {
          const f = { line: lineNo, severity: 'error', rule: 'BROAD_EXCLUSION', target: 'paths-ignore', message: `CodeQL paths-ignore "${val}" skips production code.` };
          ctx.findings.push(f);
          rowFindings.push(f);
          status = 'error';
        }
        ctx.exclusionItems.push({ line: lineNo, group: 'CodeQL paths-ignore', name: 'paths-ignore', pattern: val, status, detail: broad ? 'Broad CodeQL exclusion' : 'Scoped exclusion' });
        ctx.rows.push({
          index: ctx.rows.length + 1, line: lineNo, name: val, scope: 'paths-ignore', kind: 'exclusion',
          value: val, security: status, badge: 'IGNORE', risk: status,
          errorCount: rowFindings.length, warningCount: 0, findings: rowFindings, raw, attrs: { section, pattern: val },
        });
      } else if (section === 'queries') {
        ctx.ruleItems.push({ line: lineNo, scope: 'CodeQL', name: val, severity: 'ERROR', source: 'CodeQL Suite', status: 'ok', detail: 'CodeQL query suite' });
        ctx.rows.push({
          index: ctx.rows.length + 1, line: lineNo, name: val, scope: 'queries', kind: 'rule',
          value: val, security: 'ok', badge: 'QUERY', risk: 'ok',
          errorCount: 0, warningCount: 0, findings: [], raw, attrs: { section, query: val },
        });
      }
    }
  }
}

function parseSastConfig(bufOrStr, fileName = 'sonar-project.properties') {
  const text = Buffer.isBuffer(bufOrStr) ? bufOrStr.toString('utf8') : String(bufOrStr || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(fileName, text);
  const ctx = { rows: [], ruleItems: [], exclusionItems: [], hygieneItems: [], findings: [] };

  if (format === 'SonarQube Project Config') parseSonarProperties(lines, ctx);
  else if (format === 'Semgrep Rule Config') parseSemgrepYaml(lines, ctx);
  else if (format === 'Snyk Policy Config') parseSnykPolicy(lines, ctx);
  else if (format === 'CodeQL Config') parseCodeqlConfig(lines, ctx);
  else parseSonarProperties(lines, ctx);

  const findingErrors = ctx.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = ctx.findings.filter((f) => f.severity === 'warning').length;
  return {
    meta: { format, fileName },
    totalLines: lines.length,
    rows: ctx.rows,
    ruleItems: ctx.ruleItems,
    exclusionItems: ctx.exclusionItems,
    hygieneItems: ctx.hygieneItems,
    findings: ctx.findings,
    stats: {
      rowCount: ctx.rows.length,
      ruleCount: ctx.ruleItems.length,
      exclusionCount: ctx.exclusionItems.length,
      hygieneCount: ctx.hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const head = ['line', 'kind', 'scope', 'name', 'value', 'status', 'errors', 'warnings'].join(',');
  const body = parsed.rows.map((r) => [r.line, r.kind, r.scope, r.name, r.value, r.security, r.errorCount, r.warningCount].map(csvCell).join(','));
  return [head, ...body].join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const s = parsed.stats;
  const out = [
    `# SAST Config Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Entries: ${s.rowCount} | Rules: ${s.ruleCount} | Exclusions: ${s.exclusionCount} | Hygiene checks: ${s.hygieneCount}`,
    `- Static Findings: ${s.findingErrors} errors, ${s.findingWarnings} warnings`,
    '',
    '| Line | Type | Scope | Entry | Value | Status |',
    '| ---: | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | ${r.badge} | \`${r.scope}\` | \`${r.name}\` | \`${String(r.value).replace(/\|/g, '\\|')}\` | ${r.security} |`);
  }
  return out.join('\n') + '\n';
}

function buildAuditMarkdown(entries) {
  const totalErr = entries.reduce((a, e) => a + e.parsed.stats.findingErrors, 0);
  const totalWarn = entries.reduce((a, e) => a + e.parsed.stats.findingWarnings, 0);
  const out = [
    '# SAST & Scanner Security Audit',
    '',
    `- Files audited: ${entries.length}`,
    `- Total errors: ${totalErr} | Total warnings: ${totalWarn}`,
    '',
  ];
  for (const e of entries) {
    out.push(`## ${e.fileName} (${e.parsed.meta.format})`);
    out.push('');
    if (!e.parsed.findings.length) {
      out.push('No static security findings detected.');
    } else {
      out.push('| Line | Severity | Rule | Target | Message |');
      out.push('| ---: | --- | --- | --- | --- |');
      for (const f of e.parsed.findings) {
        out.push(`| ${f.line} | ${f.severity.toUpperCase()} | \`${f.rule}\` | \`${f.target}\` | ${f.message} |`);
      }
    }
    out.push('');
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const lMap = new Map(leftParsed.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const rMap = new Map(rightParsed.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const added = [];
  const removed = [];
  const changed = [];
  for (const [k, r] of rMap) {
    if (!lMap.has(k)) added.push(r);
    else if (lMap.get(k).value !== r.value) changed.push({ left: lMap.get(k), right: r });
  }
  for (const [k, l] of lMap) {
    if (!rMap.has(k)) removed.push(l);
  }
  const out = [
    `# SAST Config Diff: ${leftName} vs ${rightName}`,
    '',
    `- Added entries: ${added.length}`,
    `- Removed entries: ${removed.length}`,
    `- Changed entries: ${changed.length}`,
    `- Findings delta: ${leftParsed.findings.length} -> ${rightParsed.findings.length}`,
    '',
  ];
  if (changed.length) {
    out.push('## Changed', '', '| Entry | Left | Right |', '| --- | --- | --- |');
    for (const c of changed) out.push(`| \`${c.left.name}\` | \`${c.left.value}\` | \`${c.right.value}\` |`);
    out.push('');
  }
  if (added.length) {
    out.push('## Added', '', ...added.map((a) => `- \`${a.name}\`: \`${a.value}\``), '');
  }
  if (removed.length) {
    out.push('## Removed', '', ...removed.map((r) => `- \`${r.name}\`: \`${r.value}\``), '');
  }
  return out.join('\n');
}

module.exports = {
  parseSastConfig,
  detectFormat,
  isBroadExclusion,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
