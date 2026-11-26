'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseComposeFile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildArchitectureMarkdown,
  buildInventoryCsv,
} = require('../src/compose');
const { ComposeViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('Docker Compose parser, dependency graph and security checks', () => {
  it('parses services, depends_on, port collisions and security findings', () => {
    const yaml = [
      'services:',
      '  web:',
      '    image: nginx:latest',
      '    ports:',
      '      - "8080:80"',
      '    depends_on:',
      '      api:',
      '        condition: service_healthy',
      '  api:',
      '    image: node:20-alpine',
      '    privileged: true',
      '    network_mode: host',
      '    ports:',
      '      - "8080:3000"',
      '    environment:',
      '      API_SECRET: hard-coded-secret-1234',
      '    volumes:',
      '      - /var/run/docker.sock:/var/run/docker.sock',
    ].join('\n');
    const parsed = parseComposeFile(yaml, 'docker-compose.yml');
    assert.equal(parsed.stats.serviceCount, 2);
    assert.equal(parsed.stats.edgeCount, 1);
    assert.equal(parsed.stats.portCollisionCount, 1);
    assert.ok(parsed.findings.some((f) => f.category === 'Port Collision'));
    assert.ok(parsed.findings.some((f) => f.finding.includes('privileged: true')));
    assert.ok(parsed.findings.some((f) => f.finding.includes('network_mode: host')));
    assert.ok(parsed.findings.some((f) => f.finding.includes(':latest')));
    assert.ok(parsed.findings.some((f) => f.finding.includes('plaintext secret')));
    assert.ok(parsed.findings.some((f) => f.finding.includes('Docker socket')));
  });

  it('flags undefined depends_on target', () => {
    const yaml = [
      'services:',
      '  app:',
      '    image: alpine:3.20',
      '    depends_on:',
      '      - missing_db',
    ].join('\n');
    const parsed = parseComposeFile(yaml, 'compose.yml');
    assert.ok(parsed.edges[0].missing);
    assert.ok(parsed.findings.some((f) => f.category === 'Dependency'));
  });

  it('parses the bundled sample docker-compose.yml cleanly', () => {
    const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'docker-compose.yml'));
    const parsed = parseComposeFile(buf, 'docker-compose.yml');
    assert.equal(parsed.stats.serviceCount, 5);
    assert.equal(parsed.stats.portCollisionCount, 1);
    assert.ok(parsed.stats.edgeCount >= 5);
    assert.ok(parsed.stats.errorCount >= 3);
  });

  it('builds audit, diff, Mermaid architecture and CSV outputs', () => {
    const a = parseComposeFile('services:\n  api:\n    image: app:1.0\n    ports:\n      - "8080:8080"\n', 'dev.yml');
    const b = parseComposeFile('services:\n  api:\n    image: app:2.0\n    ports:\n      - "9090:8080"\n  worker:\n    image: worker:1.0\n', 'prod.yml');
    const audit = buildAuditMarkdown([{ fileName: 'dev.yml', parsed: a }]);
    assert.ok(audit.includes('# Docker Compose Security, Port & Reliability Audit'));
    const diff = buildDiffMarkdown('dev.yml', a, 'prod.yml', b);
    assert.ok(diff.includes('app:1.0 -> app:2.0'));
    assert.ok(diff.includes('| worker | Added |'));
    const arch = buildArchitectureMarkdown(b, 'prod.yml');
    assert.ok(arch.includes('```mermaid'));
    assert.ok(arch.includes('graph TD'));
    const csv = buildInventoryCsv(b);
    assert.ok(csv.includes('index,service,image,ports'));
  });
});

describe('ComposeViewModel and HTML CSP', () => {
  it('filters services and returns detail payload', () => {
    const parsed = parseComposeFile('services:\n  web:\n    image: nginx:1.27\n  db:\n    image: postgres:16\n', 'compose.yml');
    const vm = new ComposeViewModel(parsed, 'compose.yml', 120);
    assert.equal(vm.totalCount(), 2);
    assert.equal(vm.setFilter({ text: 'postgres' }), 1);
    assert.equal(vm.rows(0, 10).length, 1);
    assert.equal(vm.detail(2).name, 'db');
  });

  it('renders strict CSP without unsafe-inline', () => {
    const policy = csp('vscode-webview://x', 'nonce123');
    assert.ok(policy.includes("default-src 'none'"));
    assert.ok(!policy.includes('unsafe-inline'));
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'viewer.js', styleUri: 'viewer.css', title: 'docker-compose.yml', nonce: 'nonce123' });
    assert.ok(html.includes('nonce="nonce123"'));
  });
});
