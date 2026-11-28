'use strict';
// Offline parser and supply-chain auditor for .npmrc, .yarnrc.yml, .yarnrc, pnpm-workspace.yaml and .nvmrc.

function detectFormat(fileName) {
  const lower = String(fileName || '.npmrc').toLowerCase();
  if (lower === '.yarnrc.yml') return 'Yarn Berry YAML';
  if (lower === '.yarnrc') return 'Yarn Classic Config';
  if (lower.startsWith('pnpm-workspace')) return 'pnpm Workspace YAML';
  if (lower === '.nvmrc') return 'NVM Version Pin';
  return 'npm Config (.npmrc)';
}

function unquote(val) {
  const s = String(val || '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith('\'') && s.endsWith('\''))) {
    return s.slice(1, -1);
  }
  return s;
}

function isEnvInterpolated(val) {
  const s = String(val || '').trim();
  return /^\$\{[A-Z0-9_]+(?::-[^}]*)?\}$/i.test(s) || /^\$[A-Z0-9_]+$/i.test(s);
}

function redactSecret(val) {
  const s = String(val || '');
  if (isEnvInterpolated(s) || s.length <= 6) return s;
  return `${s.slice(0, 4)}***${s.slice(-2)}`;
}

function parseNpmrcYarnrcConfig(input, fileName = '.npmrc') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(fileName);

  const entries = [];
  const findings = [];
  let hasAuthEntry = false;
  let hasScopedRegistry = false;

  const pushFinding = (item, severity, rule, message) => {
    const f = { severity, rule, scope: `${item.scope} ${item.name}`, message, line: item.line };
    item.findings.push(f);
    findings.push(f);
  };

  if (format === 'NVM Version Pin') {
    for (let i = 0; i < lines.length; i += 1) {
      const trimmed = lines[i].trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const item = {
        name: 'node-version',
        scope: '.nvmrc',
        kind: 'setting',
        value: trimmed,
        line: i + 1,
        raw: lines[i],
        findings: [],
      };
      if (/^(node|latest|lts\/\*|lts\/[a-z]+|stable)$/i.test(trimmed)) {
        pushFinding(item, 'warning', 'npm-unpinned-node-version', `Node version "${trimmed}" is a moving alias instead of a pinned version (e.g. 22.11.0).`);
      }
      entries.push(item);
      break;
    }
  } else if (format === 'pnpm Workspace YAML') {
    let section = 'root';
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      if (/^[a-zA-Z0-9_-]+:\s*$/.test(trimmed)) {
        section = trimmed.slice(0, -1);
        continue;
      }
      const listMatch = trimmed.match(/^-\s+(.+)$/);
      if (listMatch) {
        const val = unquote(listMatch[1]);
        const item = {
          name: val,
          scope: section,
          kind: 'workspace',
          value: val,
          line: i + 1,
          raw: rawLine,
          findings: [],
        };
        if (val === '**' || val === '*') {
          pushFinding(item, 'warning', 'npm-overbroad-workspace-glob', `Workspace glob "${val}" matches every directory; narrow to explicit folders such as "packages/*".`);
        }
        entries.push(item);
        continue;
      }
      const kv = trimmed.match(/^([^:]+):\s*(.+)$/);
      if (kv) {
        const key = kv[1].trim();
        const val = unquote(kv[2]);
        entries.push({ name: key, scope: section, kind: 'setting', value: val, line: i + 1, raw: rawLine, findings: [] });
      }
    }
  } else if (format === 'Yarn Berry YAML') {
    let parentKey = 'root';
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const indent = rawLine.length - rawLine.trimStart().length;

      const listMatch = trimmed.match(/^-\s+(.+)$/);
      if (listMatch) {
        const val = unquote(listMatch[1]);
        const item = {
          name: parentKey,
          scope: parentKey,
          kind: parentKey === 'unsafeHttpWhitelist' ? 'registry' : 'setting',
          value: val,
          line: i + 1,
          raw: rawLine,
          findings: [],
        };
        if (parentKey === 'unsafeHttpWhitelist') {
          pushFinding(item, 'error', 'npm-insecure-http-registry', `unsafeHttpWhitelist allows plaintext HTTP traffic to "${val}".`);
        }
        entries.push(item);
        continue;
      }

      const kv = trimmed.match(/^([^:]+):\s*(.*)$/);
      if (!kv) continue;
      const key = unquote(kv[1].trim());
      const val = unquote(kv[2].trim());
      if (indent === 0) parentKey = key;
      if (!val) continue;

      const keyLower = key.toLowerCase();
      const isAuth = keyLower === 'npmauthtoken' || keyLower === 'npmauthident';
      const isReg = keyLower === 'npmregistryserver' || keyLower === 'npmpublishregistry';
      if (isAuth) hasAuthEntry = true;
      if (parentKey === 'npmScopes' && isReg) hasScopedRegistry = true;

      const item = {
        name: key,
        scope: indent > 0 ? parentKey : 'yarn',
        kind: isAuth ? 'auth' : (isReg ? 'registry' : 'setting'),
        value: isAuth ? redactSecret(val) : val,
        line: i + 1,
        raw: isAuth ? rawLine.replace(val, redactSecret(val)) : rawLine,
        findings: [],
      };

      if (isAuth && !isEnvInterpolated(val)) {
        pushFinding(item, 'error', 'npm-plaintext-auth-token', `${key} contains a hardcoded plaintext credential; replace with \${NPM_TOKEN} environment interpolation.`);
      }
      if (keyLower === 'enablestrictssl' && val.toLowerCase() === 'false') {
        pushFinding(item, 'error', 'npm-strict-ssl-disabled', 'enableStrictSsl is false, disabling TLS certificate verification for registry requests.');
      }
      if (isReg && /^http:\/\//i.test(val)) {
        pushFinding(item, 'error', 'npm-insecure-http-registry', `${key} uses unencrypted HTTP (${val}); switch to https://.`);
      }
      if (keyLower === 'enablescripts' && val.toLowerCase() === 'true') {
        pushFinding(item, 'warning', 'npm-lifecycle-scripts-enabled', 'enableScripts is true, allowing arbitrary postinstall scripts during dependency installs.');
      }
      entries.push(item);
    }
  } else {
    // .npmrc or classic .yarnrc
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

      let key = '';
      let val = '';
      if (trimmed.includes('=')) {
        const eq = trimmed.indexOf('=');
        key = trimmed.slice(0, eq).trim();
        val = unquote(trimmed.slice(eq + 1));
      } else {
        const sp = trimmed.match(/^([^\s]+)\s+(.+)$/);
        if (!sp) continue;
        key = unquote(sp[1]);
        val = unquote(sp[2]);
      }
      if (!key) continue;

      const keyLower = key.toLowerCase();
      const isAuth = /(:_authtoken|:_auth|:_password|^_authtoken|^_auth|^_password)$/i.test(key);
      const isScopedReg = /^@[^:]+:registry$/i.test(key);
      const isReg = keyLower === 'registry' || isScopedReg;
      if (isAuth) hasAuthEntry = true;
      if (isScopedReg) hasScopedRegistry = true;

      const scope = isScopedReg ? key.split(':')[0] : (key.startsWith('//') ? key.split(':')[0] : 'global');
      const item = {
        name: key,
        scope,
        kind: isAuth ? 'auth' : (isReg ? 'registry' : 'setting'),
        value: isAuth ? redactSecret(val) : val,
        line: i + 1,
        raw: isAuth ? rawLine.replace(val, redactSecret(val)) : rawLine,
        findings: [],
      };

      if (isAuth && val && !isEnvInterpolated(val)) {
        pushFinding(item, 'error', 'npm-plaintext-auth-token', `Plaintext auth secret in ${key}; use \${NPM_TOKEN} instead of committing tokens.`);
      }
      if (keyLower === 'strict-ssl' && val.toLowerCase() === 'false') {
        pushFinding(item, 'error', 'npm-strict-ssl-disabled', 'strict-ssl=false disables TLS certificate verification, exposing installs to MITM attacks.');
      }
      if (isReg && /^http:\/\//i.test(val)) {
        pushFinding(item, 'error', 'npm-insecure-http-registry', `Registry "${key}" uses unencrypted http:// (${val}); require https://.`);
      }
      if (keyLower === 'unsafe-perm' && val.toLowerCase() === 'true') {
        pushFinding(item, 'error', 'npm-unsafe-perm-enabled', 'unsafe-perm=true allows package lifecycle scripts to run with root privileges.');
      }
      if (keyLower === 'ignore-scripts' && val.toLowerCase() === 'false') {
        pushFinding(item, 'warning', 'npm-lifecycle-scripts-enabled', 'ignore-scripts=false permits arbitrary preinstall and postinstall shell scripts.');
      }
      if (keyLower === 'audit' && val.toLowerCase() === 'false') {
        pushFinding(item, 'warning', 'npm-audit-disabled', 'audit=false disables automatic vulnerability checks during package installs.');
      }
      entries.push(item);
    }
  }

  if (hasAuthEntry && !hasScopedRegistry) {
    const authItem = entries.find((e) => e.kind === 'auth');
    if (authItem) {
      pushFinding(
        authItem,
        'warning',
        'npm-missing-scope-registry',
        'Private registry auth is configured without an explicit @scope:registry pin, increasing dependency confusion risk.',
      );
    }
  }

  const rows = entries.map((e, idx) => {
    const errCount = e.findings.filter((f) => f.severity === 'error').length;
    const warnCount = e.findings.filter((f) => f.severity === 'warning').length;
    const risk = errCount > 0 ? 'error' : (warnCount > 0 ? 'warning' : 'ok');
    const security = errCount > 0 ? `${errCount} error(s)` : (warnCount > 0 ? `${warnCount} warning(s)` : 'Clean');
    return {
      index: idx,
      line: e.line,
      name: e.name,
      scope: e.scope,
      kind: e.kind,
      value: e.value || '(empty)',
      security,
      badge: e.kind,
      risk,
      errorCount: errCount,
      warningCount: warnCount,
      raw: e.raw,
      findings: e.findings,
      attrs: { key: e.name, scope: e.scope, kind: e.kind, value: e.value || '(empty)' },
    };
  });

  const registries = rows.filter((r) => r.kind === 'registry' || r.kind === 'auth');
  const settings = rows.filter((r) => r.kind === 'setting' || r.kind === 'workspace');
  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format,
      fileName,
      scopedPin: hasScopedRegistry ? 'pinned' : 'none',
    },
    totalLines: lines.length,
    rows,
    registries,
    settings,
    findings,
    stats: {
      rowCount: rows.length,
      registryCount: registries.length,
      settingCount: settings.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildAuditMarkdown(entries) {
  const out = ['# NPMRC & Yarnrc Supply-Chain Audit', ''];
  for (const e of entries) {
    const p = e.parsed;
    out.push(`## ${e.fileName}`);
    out.push('');
    out.push(`Format is ${p.meta.format}. Parsed ${p.stats.registryCount} registry and auth entries, ${p.stats.settingCount} settings, ${p.stats.findingErrors} errors and ${p.stats.findingWarnings} warnings.`);
    out.push('');
    if (!p.findings.length) {
      out.push('No security or hygiene findings detected.');
      out.push('');
    } else {
      out.push('| Severity | Rule | Scope | Line | Message |');
      out.push('| --- | --- | --- | ---: | --- |');
      for (const f of p.findings) {
        out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lMap = new Map(left.rows.map((d) => [`${d.scope} ${d.name}`, d.value]));
  const rMap = new Map(right.rows.map((d) => [`${d.scope} ${d.name}`, d.value]));
  const keys = Array.from(new Set([...lMap.keys(), ...rMap.keys()])).sort();
  const changes = [];
  for (const k of keys) {
    const lv = lMap.has(k) ? lMap.get(k) : '(missing)';
    const rv = rMap.has(k) ? rMap.get(k) : '(missing)';
    if (lv !== rv) changes.push({ key: k, left: lv, right: rv });
  }
  const out = [
    '# NPMRC & Yarnrc Config Diff',
    '',
    `Compared \`${leftName}\` (${left.stats.rowCount} entries, ${left.stats.findingErrors} errors) against \`${rightName}\` (${right.stats.rowCount} entries, ${right.stats.findingErrors} errors).`,
    '',
  ];
  if (!changes.length) {
    out.push('No configuration differences detected.');
  } else {
    out.push('| Setting | Baseline | Target |');
    out.push('| --- | --- | --- |');
    for (const c of changes) {
      out.push(`| \`${c.key}\` | \`${String(c.left).replace(/\|/g, '\\|')}\` | \`${String(c.right).replace(/\|/g, '\\|')}\` |`);
    }
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# NPMRC & Yarnrc Config Inventory (${fileName})`,
    '',
    `Parsed ${parsed.stats.registryCount} registry and auth entries, ${parsed.stats.settingCount} settings, ${parsed.stats.findingErrors} errors and ${parsed.stats.findingWarnings} warnings.`,
    '',
    '| Name | Scope | Kind | Value | Security | Line |',
    '| --- | --- | --- | --- | --- | ---: |',
  ];
  for (const r of parsed.rows) {
    out.push(`| \`${r.name}\` | ${r.scope} | ${r.kind} | \`${String(r.value).replace(/\|/g, '\\|')}\` | ${r.security} | ${r.line} |`);
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryCsv(parsed) {
  const lines = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    lines.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseNpmrcYarnrcConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
