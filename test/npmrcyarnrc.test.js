'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseNpmrcYarnrcConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/npmrcyarnrc');
const { NpmrcYarnrcViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleNpmrc = fs.readFileSync(path.join(__dirname, '..', 'samples', '.npmrc'), 'utf8');
const sampleYarnrc = fs.readFileSync(path.join(__dirname, '..', 'samples', '.yarnrc.yml'), 'utf8');

describe('NPMRC & Yarnrc Auditor parser and supply-chain checks', () => {
  it('parses sample .npmrc with registries, auth entries and findings', () => {
    const parsed = parseNpmrcYarnrcConfig(sampleNpmrc, '.npmrc');
    assert.equal(parsed.meta.format, 'npm Config (.npmrc)');
    assert.ok(parsed.stats.registryCount >= 2);
    assert.ok(parsed.stats.findingErrors >= 4);
    assert.ok(parsed.stats.findingWarnings >= 3);
  });

  it('flags plaintext auth token, strict-ssl=false, http registry, unsafe-perm, lifecycle scripts, audit=false and missing scope pin', () => {
    const parsed = parseNpmrcYarnrcConfig(sampleNpmrc, '.npmrc');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('npm-plaintext-auth-token'));
    assert.ok(rules.has('npm-strict-ssl-disabled'));
    assert.ok(rules.has('npm-insecure-http-registry'));
    assert.ok(rules.has('npm-unsafe-perm-enabled'));
    assert.ok(rules.has('npm-lifecycle-scripts-enabled'));
    assert.ok(rules.has('npm-audit-disabled'));
    assert.ok(rules.has('npm-missing-scope-registry'));
  });

  it('parses sample .yarnrc.yml and flags plaintext token, enableStrictSsl=false, http registry and unsafeHttpWhitelist', () => {
    const parsed = parseNpmrcYarnrcConfig(sampleYarnrc, '.yarnrc.yml');
    assert.equal(parsed.meta.format, 'Yarn Berry YAML');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('npm-plaintext-auth-token'));
    assert.ok(rules.has('npm-strict-ssl-disabled'));
    assert.ok(rules.has('npm-insecure-http-registry'));
    assert.ok(rules.has('npm-lifecycle-scripts-enabled'));
  });

  it('parses pnpm-workspace.yaml and .nvmrc cleanly', () => {
    const ws = parseNpmrcYarnrcConfig('packages:\n  - "packages/*"\n  - "**"\n', 'pnpm-workspace.yaml');
    assert.equal(ws.meta.format, 'pnpm Workspace YAML');
    assert.ok(ws.findings.some((f) => f.rule === 'npm-overbroad-workspace-glob'));

    const nvm = parseNpmrcYarnrcConfig('lts/*\n', '.nvmrc');
    assert.equal(nvm.meta.format, 'NVM Version Pin');
    assert.ok(nvm.findings.some((f) => f.rule === 'npm-unpinned-node-version'));
  });

  it('reports zero findings on hardened .npmrc with env token and scoped HTTPS registry', () => {
    const clean = [
      'registry=https://registry.npmjs.org/',
      '@acme:registry=https://npm.pkg.github.com/',
      '//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}',
      'strict-ssl=true',
      'ignore-scripts=true',
      'audit=true',
    ].join('\n');
    const parsed = parseNpmrcYarnrcConfig(clean, '.npmrc');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
  });

  it('supports view model filtering, pagination and detail lookup', () => {
    const parsed = parseNpmrcYarnrcConfig(sampleNpmrc, '.npmrc');
    const vm = new NpmrcYarnrcViewModel(parsed, '.npmrc', sampleNpmrc.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings' });
    assert.ok(fCount > 0 && fCount < vm.totalCount());
    const tCount = vm.setFilter({ text: 'strict-ssl' });
    assert.equal(tCount, 1);
    const d = vm.detail(0);
    assert.ok(d && d.name);
  });

  it('generates audit, diff, inventory markdown and csv reports', () => {
    const p1 = parseNpmrcYarnrcConfig(sampleNpmrc, '.npmrc');
    const p2 = parseNpmrcYarnrcConfig(sampleYarnrc, '.yarnrc.yml');
    const audit = buildAuditMarkdown([{ fileName: '.npmrc', parsed: p1 }]);
    assert.match(audit, /NPMRC & Yarnrc Supply-Chain Audit/);
    assert.match(audit, /npm-plaintext-auth-token/);
    const diff = buildDiffMarkdown('.npmrc', p1, '.yarnrc.yml', p2);
    assert.match(diff, /NPMRC & Yarnrc Config Diff/);
    const invMd = buildInventoryMarkdown(p1, '.npmrc');
    assert.match(invMd, /NPMRC & Yarnrc Config Inventory/);
    const invCsv = buildInventoryCsv(p1);
    assert.match(invCsv, /^name,scope,kind,value,security,risk,line/m);
  });

  it('builds strict CSP editor HTML', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'a.js', styleUri: 'a.css', title: '.npmrc', nonce: 'abc123' });
    assert.match(html, /default-src 'none'/);
    assert.match(html, /script-src 'nonce-abc123'/);
    assert.match(csp('vscode-webview://x', 'n1'), /style-src vscode-webview:\/\/x 'nonce-n1'/);
  });
});
