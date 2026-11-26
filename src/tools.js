'use strict';
// Pro tools for Docker Compose Graph Viewer:
//   1. auditCompose: Offline Markdown security, port-conflict and reliability audit across one file or a folder.
//   2. diffCompose: Two-file Docker Compose comparator in Markdown.
//   3. exportArchitecture: Non-destructive Mermaid diagram + Markdown/CSV service inventory export.
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const {
  parseComposeFile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildArchitectureMarkdown,
  buildInventoryCsv,
} = require('./compose');

const YAML_FILE_RE = /\.ya?ml$/i;
const YAML_FILTERS = { 'Docker Compose YAML': ['yml', 'yaml'] };

function uniquePath(targetPath) {
  if (!fs.existsSync(targetPath)) return targetPath;
  const dir = path.dirname(targetPath);
  const ext = path.extname(targetPath);
  const base = path.basename(targetPath, ext);
  for (let i = 1; i < 10000; i += 1) {
    const cand = path.join(dir, `${base}-${i}${ext}`);
    if (!fs.existsSync(cand)) return cand;
  }
  return path.join(dir, `${base}-${Date.now()}${ext}`);
}

async function resolveTargetUri(uri, provider, openLabel = 'Select Docker Compose file') {
  if (uri && uri.scheme) return uri;
  if (provider && provider.active && provider.active.uri) return provider.active.uri;
  const ed = vscode.window.activeTextEditor;
  if (ed && ed.document && YAML_FILE_RE.test(path.basename(ed.document.uri.fsPath || ed.document.uri.path))) {
    return ed.document.uri;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    filters: YAML_FILTERS,
    openLabel,
  });
  return picked && picked[0] ? picked[0] : null;
}

function listComposeFilesInDir(dirPath, maxDepth = 4) {
  const out = [];
  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git') continue;
      const full = path.join(dir, e.name);
      if (e.isFile() && YAML_FILE_RE.test(e.name)) out.push(full);
      else if (e.isDirectory() && depth < maxDepth) walk(full, depth + 1);
    }
  }
  walk(dirPath, 0);
  return out.sort();
}

function createTools({ provider, pro, reach }) {
  async function auditCompose(uri, opts = {}) {
    if (!(await pro.allowed('auditCompose', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const isDir = target.scheme === 'file' && fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory();
    const files = isDir ? listComposeFilesInDir(targetPath) : [targetPath];
    if (!files.length) {
      vscode.window.showInformationMessage('No Docker Compose YAML files were found in this folder.');
      return undefined;
    }

    const entries = [];
    for (const f of files) {
      const buf = f === targetPath && target.scheme !== 'file'
        ? Buffer.from(await vscode.workspace.fs.readFile(target))
        : fs.readFileSync(f);
      entries.push({ fileName: path.basename(f), parsed: parseComposeFile(buf, path.basename(f)) });
    }
    const md = buildAuditMarkdown(entries);
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('auditCompose');
    if (reach) reach.refresh();
    return { files: files.length, markdown: md };
  }

  async function diffCompose(uri, opts = {}) {
    if (!(await pro.allowed('diffCompose', opts))) return undefined;
    const left = await resolveTargetUri(uri, provider, 'Select baseline Docker Compose file');
    if (!left) return undefined;

    let right = opts.compareUri || null;
    if (!right) {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        filters: YAML_FILTERS,
        openLabel: 'Select second Docker Compose file to compare',
      });
      right = picked && picked[0] ? picked[0] : null;
    }
    if (!right) return undefined;

    const leftBuf = Buffer.from(await vscode.workspace.fs.readFile(left));
    const rightBuf = Buffer.from(await vscode.workspace.fs.readFile(right));
    const leftName = path.basename(left.fsPath || left.path);
    const rightName = path.basename(right.fsPath || right.path);
    const md = buildDiffMarkdown(
      leftName,
      parseComposeFile(leftBuf, leftName),
      rightName,
      parseComposeFile(rightBuf, rightName),
    );
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('diffCompose');
    if (reach) reach.refresh();
    return { markdown: md };
  }

  async function exportArchitecture(uri, opts = {}) {
    if (!(await pro.allowed('exportArchitecture', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const bytes = await vscode.workspace.fs.readFile(target);
    const baseName = path.basename(targetPath);
    const parsed = parseComposeFile(Buffer.from(bytes), baseName);
    const stemRaw = baseName.replace(/\.ya?ml$/i, '') || 'compose';
    const defaultOut = uniquePath(path.join(path.dirname(targetPath), `${stemRaw}.architecture.md`));
    const saveUri = opts.outPath
      ? vscode.Uri.file(uniquePath(opts.outPath))
      : await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(defaultOut),
        filters: { 'Markdown Architecture Report': ['md'] },
        saveLabel: 'Save Docker Compose architecture and inventory',
      });
    if (!saveUri) return undefined;

    const mdPath = uniquePath(saveUri.fsPath);
    const dir = path.dirname(mdPath);
    const stem = path.basename(mdPath, '.md').replace(/\.architecture$/i, '');
    const csvPath = uniquePath(path.join(dir, `${stem}.services.csv`));

    fs.writeFileSync(mdPath, buildArchitectureMarkdown(parsed, baseName), 'utf8');
    fs.writeFileSync(csvPath, buildInventoryCsv(parsed), 'utf8');

    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(mdPath));
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('exportArchitecture');
    if (reach) reach.refresh();
    return { files: [mdPath, csvPath], services: parsed.stats.serviceCount };
  }

  return { auditCompose, diffCompose, exportArchitecture };
}

module.exports = { createTools, uniquePath, listComposeFilesInDir };
