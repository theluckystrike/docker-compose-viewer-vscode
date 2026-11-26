'use strict';
// Pure-JS offline Docker Compose YAML parser, dependency graph, network/volume matrix,
// port-collision detector, security checker and report builders. Zero external dependencies.

const SECRET_KEY_RE = /(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|jwt[_-]?secret)/i;
const SECRET_VAL_RE = /\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,})\b/;
const PLACEHOLDER_RE = /^(?:changeme|placeholder|example|dummy|test|replace[_-]?me|\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|redacted|xxx+|\*+)$/i;
const DB_PORTS = new Set(['5432', '3306', '27017', '6379', '1433', '5984', '9200']);

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && line[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function splitInline(text) {
  const out = [];
  let cur = '';
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && text[i - 1] !== '\\') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '[' || ch === '{') depth += 1;
      else if (ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
      else if (ch === ',' && depth === 0) {
        out.push(cur.trim());
        cur = '';
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function parseScalar(raw) {
  const s = String(raw || '').trim();
  if (s === '' || s === '~' || s === 'null' || s === 'Null' || s === 'NULL') return null;
  if (s === 'true' || s === 'True' || s === 'TRUE') return true;
  if (s === 'false' || s === 'False' || s === 'FALSE') return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  if (/^-?\d+\.\d+$/.test(s)) return Number(s);
  if ((s.startsWith('"') && s.endsWith('"') && s.length >= 2) || (s.startsWith("'") && s.endsWith("'") && s.length >= 2)) {
    return s.slice(1, -1);
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitInline(inner).map((item) => parseScalar(item));
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    const obj = {};
    if (!inner) return obj;
    for (const part of splitInline(inner)) {
      const idx = part.indexOf(':');
      if (idx > 0) {
        const k = parseScalar(part.slice(0, idx));
        const v = parseScalar(part.slice(idx + 1));
        obj[String(k)] = v;
      }
    }
    return obj;
  }
  return s;
}

function findKeySep(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && text[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === ':' && !inSingle && !inDouble) {
      if (i + 1 === text.length || /\s/.test(text[i + 1])) return i;
    }
  }
  return -1;
}

function parseYaml(text) {
  const rawLines = String(text || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const tokens = [];
  for (let i = 0; i < rawLines.length; i += 1) {
    const clean = stripInlineComment(rawLines[i]).replace(/\t/g, '  ');
    if (!clean.trim()) continue;
    const indent = clean.match(/^ */)[0].length;
    tokens.push({ indent, text: clean.trim(), line: i + 1 });
  }
  if (!tokens.length) return { doc: {}, lineMap: {} };

  let pos = 0;
  const lineMap = {};

  function parseBlock(minIndent, pathPrefix) {
    if (pos >= tokens.length || tokens[pos].indent < minIndent) return null;
    if (tokens[pos].text === '-' || tokens[pos].text.startsWith('- ')) {
      return parseSeq(tokens[pos].indent);
    }
    return parseMap(tokens[pos].indent, pathPrefix);
  }

  function readBlockScalar(parentIndent) {
    const lines = [];
    while (pos < tokens.length && tokens[pos].indent > parentIndent) {
      lines.push(tokens[pos].text);
      pos += 1;
    }
    return lines.join('\n');
  }

  function parseSeq(seqIndent) {
    const arr = [];
    while (pos < tokens.length) {
      const tok = tokens[pos];
      if (tok.indent !== seqIndent) break;
      if (!(tok.text === '-' || tok.text.startsWith('- '))) break;
      const rest = tok.text === '-' ? '' : tok.text.slice(2).trim();
      pos += 1;
      if (!rest) {
        if (pos < tokens.length && tokens[pos].indent > seqIndent) {
          arr.push(parseBlock(tokens[pos].indent, ''));
        } else {
          arr.push(null);
        }
      } else {
        const sep = findKeySep(rest);
        if (sep > 0) {
          const itemObj = {};
          const k = String(parseScalar(rest.slice(0, sep)));
          const vRaw = rest.slice(sep + 1).trim();
          const itemIndent = seqIndent + 2;
          if (!vRaw) {
            if (pos < tokens.length && tokens[pos].indent > itemIndent) {
              itemObj[k] = parseBlock(tokens[pos].indent, '');
            } else {
              itemObj[k] = null;
            }
          } else if (vRaw === '|' || vRaw === '>' || vRaw === '|-' || vRaw === '>-') {
            itemObj[k] = readBlockScalar(itemIndent);
          } else {
            itemObj[k] = parseScalar(vRaw);
          }
          if (pos < tokens.length && tokens[pos].indent >= itemIndent && !(tokens[pos].indent === seqIndent && tokens[pos].text.startsWith('-'))) {
            const extra = parseMap(tokens[pos].indent, '');
            if (extra && typeof extra === 'object' && !Array.isArray(extra)) {
              Object.assign(itemObj, extra);
            }
          }
          arr.push(itemObj);
        } else {
          arr.push(parseScalar(rest));
        }
      }
    }
    return arr;
  }

  function parseMap(mapIndent, pathPrefix) {
    const obj = {};
    while (pos < tokens.length) {
      const tok = tokens[pos];
      if (tok.indent < mapIndent) break;
      if (tok.indent > mapIndent) {
        pos += 1;
        continue;
      }
      if (tok.text === '-' || tok.text.startsWith('- ')) break;
      const sep = findKeySep(tok.text);
      if (sep <= 0) {
        pos += 1;
        continue;
      }
      const k = String(parseScalar(tok.text.slice(0, sep)));
      const fullKey = pathPrefix ? `${pathPrefix}.${k}` : k;
      if (!(fullKey in lineMap)) lineMap[fullKey] = tok.line;
      const vRaw = tok.text.slice(sep + 1).trim();
      pos += 1;
      if (!vRaw) {
        if (pos < tokens.length && tokens[pos].indent > mapIndent) {
          obj[k] = parseBlock(tokens[pos].indent, fullKey);
        } else if (pos < tokens.length && tokens[pos].indent === mapIndent && (tokens[pos].text === '-' || tokens[pos].text.startsWith('- '))) {
          obj[k] = parseSeq(mapIndent);
        } else {
          obj[k] = null;
        }
      } else if (vRaw === '|' || vRaw === '>' || vRaw === '|-' || vRaw === '>-') {
        obj[k] = readBlockScalar(mapIndent);
      } else {
        obj[k] = parseScalar(vRaw);
      }
    }
    return obj;
  }

  const doc = parseBlock(tokens[0].indent, '') || {};
  return { doc: typeof doc === 'object' && !Array.isArray(doc) ? doc : {}, lineMap };
}

function parsePortMapping(entry) {
  if (entry == null) return null;
  if (typeof entry === 'object') {
    const hostPort = entry.published != null ? String(entry.published) : '';
    const containerPort = entry.target != null ? String(entry.target) : '';
    const hostIp = entry.host_ip ? String(entry.host_ip) : '0.0.0.0';
    const protocol = entry.protocol ? String(entry.protocol).toLowerCase() : 'tcp';
    return {
      raw: `${hostIp !== '0.0.0.0' ? `${hostIp}:` : ''}${hostPort ? `${hostPort}:` : ''}${containerPort}/${protocol}`,
      hostIp,
      hostPort,
      containerPort,
      protocol,
    };
  }
  const raw = String(entry).trim();
  if (!raw) return null;
  let proto = 'tcp';
  let body = raw;
  const slashIdx = body.lastIndexOf('/');
  if (slashIdx > 0) {
    proto = body.slice(slashIdx + 1).toLowerCase() || 'tcp';
    body = body.slice(0, slashIdx);
  }
  const parts = body.split(':');
  let hostIp = '0.0.0.0';
  let hostPort = '';
  let containerPort = '';
  if (parts.length === 1) {
    containerPort = parts[0];
  } else if (parts.length === 2) {
    hostPort = parts[0];
    containerPort = parts[1];
  } else if (parts.length >= 3) {
    hostIp = parts.slice(0, parts.length - 2).join(':');
    hostPort = parts[parts.length - 2];
    containerPort = parts[parts.length - 1];
  }
  return { raw, hostIp, hostPort, containerPort, protocol: proto };
}

function parseDependsOn(raw) {
  if (!raw) return [];
  if (Array.isArray(raw)) {
    return raw.filter(Boolean).map((name) => ({ target: String(name), condition: 'service_started' }));
  }
  if (typeof raw === 'object') {
    return Object.entries(raw).map(([target, cfg]) => ({
      target: String(target),
      condition: cfg && typeof cfg === 'object' && cfg.condition ? String(cfg.condition) : 'service_started',
    }));
  }
  return [];
}

function parseNetworks(raw) {
  if (!raw) return ['default'];
  if (Array.isArray(raw)) return raw.filter(Boolean).map(String);
  if (typeof raw === 'object') return Object.keys(raw);
  return ['default'];
}

function parseVolumes(raw) {
  if (!Array.isArray(raw)) return [];
  return raw.map((entry) => {
    if (entry && typeof entry === 'object') {
      const source = String(entry.source || '');
      const target = String(entry.target || '');
      const type = String(entry.type || (source.startsWith('.') || source.startsWith('/') ? 'bind' : 'volume'));
      return { raw: `${source}:${target}`, source, target, type, readOnly: !!entry.read_only };
    }
    const s = String(entry || '').trim();
    const parts = s.split(':');
    const source = parts.length >= 2 ? parts[0] : '';
    const target = parts.length >= 2 ? parts[1] : parts[0];
    const mode = parts.length >= 3 ? parts[2] : '';
    const isBind = source.startsWith('.') || source.startsWith('/') || source.startsWith('~');
    return { raw: s, source, target, type: isBind ? 'bind' : (source ? 'volume' : 'anonymous'), readOnly: mode.includes('ro') };
  }).filter((v) => v.raw);
}

function parseEnv(raw) {
  const out = [];
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const s = String(item || '');
      const eq = s.indexOf('=');
      if (eq > 0) out.push({ key: s.slice(0, eq).trim(), value: s.slice(eq + 1).trim() });
      else if (s.trim()) out.push({ key: s.trim(), value: '' });
    }
  } else if (raw && typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) {
      out.push({ key: String(k), value: v == null ? '' : String(v) });
    }
  }
  return out;
}

function extractServiceRawYaml(lines, serviceName, startLine) {
  if (!startLine || startLine < 1) return '';
  const idx = startLine - 1;
  const baseIndent = (lines[idx] || '').match(/^ */)[0].length;
  const out = [lines[idx]];
  for (let i = idx + 1; i < lines.length; i += 1) {
    const l = lines[i];
    if (l.trim() && !l.trim().startsWith('#')) {
      const ind = l.match(/^ */)[0].length;
      if (ind <= baseIndent) break;
    }
    out.push(l);
  }
  return out.join('\n').trimEnd();
}

function parseComposeFile(input, fileName = 'docker-compose.yml') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const rawLines = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const { doc, lineMap } = parseYaml(text);
  const rawServices = (doc.services && typeof doc.services === 'object' && !Array.isArray(doc.services)) ? doc.services : {};
  const topNetworks = (doc.networks && typeof doc.networks === 'object' && !Array.isArray(doc.networks)) ? Object.keys(doc.networks) : [];
  const topVolumes = (doc.volumes && typeof doc.volumes === 'object' && !Array.isArray(doc.volumes)) ? Object.keys(doc.volumes) : [];

  const services = [];
  const findings = [];
  const edges = [];
  const portBindings = new Map(); // hostIp:hostPort/proto -> [serviceNames]
  const networkMatrix = new Map(); // netName -> Set(serviceName)
  const volumeMatrix = new Map(); // volName -> Set(serviceName)

  const serviceNames = Object.keys(rawServices);

  serviceNames.forEach((name, idx) => {
    const cfg = (rawServices[name] && typeof rawServices[name] === 'object') ? rawServices[name] : {};
    const line = lineMap[`services.${name}`] || 1;
    const image = typeof cfg.image === 'string' ? cfg.image : '';
    const build = cfg.build ? (typeof cfg.build === 'string' ? cfg.build : (cfg.build.context || 'custom build')) : '';
    const dependsOn = parseDependsOn(cfg.depends_on);
    const ports = Array.isArray(cfg.ports) ? cfg.ports.map(parsePortMapping).filter(Boolean) : [];
    const networks = parseNetworks(cfg.networks);
    const volumes = parseVolumes(cfg.volumes);
    const env = parseEnv(cfg.environment);
    const networkMode = typeof cfg.network_mode === 'string' ? cfg.network_mode : '';
    const restart = typeof cfg.restart === 'string' ? cfg.restart : '';
    const user = cfg.user != null ? String(cfg.user) : '';
    const privileged = cfg.privileged === true;
    const srvFindings = [];

    const addFinding = (severity, category, message) => {
      const f = { severity, category, service: name, line, finding: message };
      srvFindings.push(f);
      findings.push(f);
    };

    // Dependency edges
    for (const dep of dependsOn) {
      const exists = serviceNames.includes(dep.target);
      edges.push({ from: name, to: dep.target, condition: dep.condition, missing: !exists, line });
      if (!exists) {
        addFinding('error', 'Dependency', `Service "${name}" depends_on undefined service "${dep.target}".`);
      }
    }

    // Networks matrix
    if (!networkMode) {
      for (const net of networks) {
        if (!networkMatrix.has(net)) networkMatrix.set(net, new Set());
        networkMatrix.get(net).add(name);
      }
    }

    // Volumes matrix & docker.sock check
    for (const vol of volumes) {
      if (vol.source) {
        if (!volumeMatrix.has(vol.source)) volumeMatrix.set(vol.source, new Set());
        volumeMatrix.get(vol.source).add(name);
      }
      if (vol.source.includes('docker.sock') || vol.target.includes('docker.sock')) {
        addFinding('error', 'Security', `Service "${name}" mounts Docker socket (${vol.raw}).`);
      }
    }

    // Port bindings & exposed DB port check
    for (const p of ports) {
      if (p.hostPort) {
        const key = `${p.hostIp}:${p.hostPort}/${p.protocol}`;
        if (!portBindings.has(key)) portBindings.set(key, []);
        portBindings.get(key).push({ service: name, line, raw: p.raw });
        if ((p.hostIp === '0.0.0.0' || p.hostIp === '') && DB_PORTS.has(p.containerPort)) {
          addFinding('warning', 'Exposure', `Service "${name}" exposes database port ${p.containerPort} on all interfaces (${p.raw}).`);
        }
      }
    }

    // Security checks
    if (privileged) {
      addFinding('error', 'Security', `Service "${name}" runs with privileged: true.`);
    }
    if (networkMode === 'host') {
      addFinding('error', 'Security', `Service "${name}" uses network_mode: host.`);
    }
    if (user === '0' || user === 'root' || user.startsWith('0:') || user.startsWith('root:')) {
      addFinding('error', 'Security', `Service "${name}" explicitly runs as root (user: ${user}).`);
    }
    if (image) {
      const hasTag = image.includes(':') && !image.endsWith(':');
      const hasDigest = image.includes('@sha256:');
      if (image.endsWith(':latest')) {
        addFinding('warning', 'Image', `Service "${name}" uses mutable :latest tag (${image}).`);
      } else if (!hasTag && !hasDigest) {
        addFinding('warning', 'Image', `Service "${name}" image "${image}" has no explicit tag or digest.`);
      }
    }
    for (const e of env) {
      if (e.value && !PLACEHOLDER_RE.test(e.value) && (SECRET_KEY_RE.test(e.key) || SECRET_VAL_RE.test(e.value))) {
        addFinding('error', 'Secret', `Service "${name}" environment variable "${e.key}" appears to contain a plaintext secret.`);
      }
    }
    if (!restart) {
      addFinding('warning', 'Reliability', `Service "${name}" has no restart policy configured.`);
    }

    const errCount = srvFindings.filter((f) => f.severity === 'error').length;
    const warnCount = srvFindings.filter((f) => f.severity === 'warning').length;
    services.push({
      index: idx + 1,
      name,
      image: image || (build ? `(build: ${build})` : '(none)'),
      build,
      dependsOn,
      ports,
      networks: networkMode ? [`mode:${networkMode}`] : networks,
      volumes,
      env,
      networkMode,
      restart: restart || '-',
      privileged,
      user: user || '-',
      line,
      errorCount: errCount,
      warningCount: warnCount,
      status: errCount > 0 ? 'error' : (warnCount > 0 ? 'warning' : 'ok'),
      findings: srvFindings,
      rawYaml: extractServiceRawYaml(rawLines, name, line),
    });
  });

  // Port collision detection
  const portCollisions = [];
  for (const [binding, list] of portBindings.entries()) {
    if (list.length > 1) {
      const svcs = list.map((x) => x.service);
      portCollisions.push({ binding, services: svcs });
      for (const item of list) {
        const srv = services.find((s) => s.name === item.service);
        const f = {
          severity: 'error',
          category: 'Port Collision',
          service: item.service,
          line: item.line,
          finding: `Host port ${binding} collides across services: ${svcs.join(', ')}.`,
        };
        findings.push(f);
        if (srv) {
          srv.findings.push(f);
          srv.errorCount += 1;
          srv.status = 'error';
        }
      }
    }
  }

  const networkRows = [...networkMatrix.entries()].map(([name, set]) => ({
    name,
    declared: topNetworks.includes(name) || name === 'default',
    services: [...set],
  }));
  const volumeRows = [...volumeMatrix.entries()].map(([name, set]) => ({
    name,
    declared: topVolumes.includes(name),
    isBind: name.startsWith('.') || name.startsWith('/') || name.startsWith('~'),
    services: [...set],
  }));

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;

  return {
    fileName,
    composeVersion: doc.version ? String(doc.version) : 'compose-spec',
    services,
    edges,
    networkRows,
    volumeRows,
    portCollisions,
    findings,
    stats: {
      serviceCount: services.length,
      edgeCount: edges.length,
      networkCount: networkRows.length,
      volumeCount: volumeRows.length,
      portCollisionCount: portCollisions.length,
      errorCount,
      warningCount,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# Docker Compose Security, Port & Reliability Audit',
    '',
    `Generated offline on ${new Date().toISOString().slice(0, 10)}.`,
    '',
    '## File Summary',
    '',
    '| File | Services | Dependencies | Port Collisions | Errors | Warnings |',
    '| --- | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const e of entries) {
    const s = e.parsed.stats;
    lines.push(`| ${e.fileName} | ${s.serviceCount} | ${s.edgeCount} | ${s.portCollisionCount} | ${s.errorCount} | ${s.warningCount} |`);
  }
  lines.push('', '## Findings', '');
  const allFindings = entries.flatMap((e) => e.parsed.findings.map((f) => ({ file: e.fileName, ...f })));
  if (!allFindings.length) {
    lines.push('All scanned Docker Compose services passed security, port and reliability checks.');
  } else {
    lines.push('| File | Severity | Category | Service | Line | Finding |');
    lines.push('| --- | --- | --- | --- | ---: | --- |');
    for (const f of allFindings) {
      lines.push(`| ${f.file} | ${f.severity.toUpperCase()} | ${f.category} | ${f.service} | ${f.line} | ${f.finding.replace(/\|/g, '\\|')} |`);
    }
  }
  return lines.join('\n') + '\n';
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const leftMap = new Map(leftParsed.services.map((s) => [s.name, s]));
  const rightMap = new Map(rightParsed.services.map((s) => [s.name, s]));
  const allNames = [...new Set([...leftMap.keys(), ...rightMap.keys()])].sort();

  const lines = [
    '# Docker Compose Comparison',
    '',
    `- Baseline: \`${leftName}\` (${leftParsed.stats.serviceCount} services, ${leftParsed.stats.errorCount} errors, ${leftParsed.stats.warningCount} warnings)`,
    `- Target: \`${rightName}\` (${rightParsed.stats.serviceCount} services, ${rightParsed.stats.errorCount} errors, ${rightParsed.stats.warningCount} warnings)`,
    '',
    '| Service | Change | Image | Ports | Dependencies | Findings Delta |',
    '| --- | --- | --- | --- | --- | --- |',
  ];

  for (const name of allNames) {
    const a = leftMap.get(name);
    const b = rightMap.get(name);
    if (!a && b) {
      const ports = b.ports.map((p) => p.raw).join(', ') || '-';
      const deps = b.dependsOn.map((d) => d.target).join(', ') || '-';
      lines.push(`| ${name} | Added | ${b.image} | ${ports} | ${deps} | +${b.findings.length} |`);
    } else if (a && !b) {
      const ports = a.ports.map((p) => p.raw).join(', ') || '-';
      const deps = a.dependsOn.map((d) => d.target).join(', ') || '-';
      lines.push(`| ${name} | Removed | ${a.image} | ${ports} | ${deps} | -${a.findings.length} |`);
    } else {
      const aPorts = a.ports.map((p) => p.raw).join(', ') || '-';
      const bPorts = b.ports.map((p) => p.raw).join(', ') || '-';
      const aDeps = a.dependsOn.map((d) => d.target).join(', ') || '-';
      const bDeps = b.dependsOn.map((d) => d.target).join(', ') || '-';
      const imgDelta = a.image === b.image ? b.image : `${a.image} -> ${b.image}`;
      const portDelta = aPorts === bPorts ? bPorts : `${aPorts} -> ${bPorts}`;
      const depDelta = aDeps === bDeps ? bDeps : `${aDeps} -> ${bDeps}`;
      const fDelta = b.findings.length - a.findings.length;
      const changed = a.image !== b.image || aPorts !== bPorts || aDeps !== bDeps || fDelta !== 0 || a.rawYaml !== b.rawYaml;
      lines.push(`| ${name} | ${changed ? 'Changed' : 'Unchanged'} | ${imgDelta} | ${portDelta} | ${depDelta} | ${fDelta >= 0 ? `+${fDelta}` : fDelta} |`);
    }
  }
  return lines.join('\n') + '\n';
}

function mermaidId(name) {
  return String(name).replace(/[^A-Za-z0-9_]/g, '_');
}

function buildArchitectureMarkdown(parsed, fileName) {
  const lines = [
    `# Docker Compose Architecture (${fileName})`,
    '',
    '## Service Dependency Diagram',
    '',
    '```mermaid',
    'graph TD',
  ];
  for (const s of parsed.services) {
    lines.push(`  ${mermaidId(s.name)}["${s.name} (${s.image.replace(/"/g, "'")})"]`);
  }
  for (const e of parsed.edges) {
    lines.push(`  ${mermaidId(e.from)} -->|${e.condition}| ${mermaidId(e.to)}`);
  }
  lines.push('```', '', '## Service Inventory', '');
  lines.push('| # | Service | Image | Ports | Networks | Depends On | Status |');
  lines.push('| ---: | --- | --- | --- | --- | --- | --- |');
  for (const s of parsed.services) {
    const ports = s.ports.map((p) => p.raw).join(', ') || '-';
    const nets = s.networks.join(', ') || '-';
    const deps = s.dependsOn.map((d) => d.target).join(', ') || '-';
    lines.push(`| ${s.index} | ${s.name} | ${s.image.replace(/\|/g, '\\|')} | ${ports} | ${nets} | ${deps} | ${s.status.toUpperCase()} |`);
  }
  return lines.join('\n') + '\n';
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = ['index', 'service', 'image', 'ports', 'networks', 'volumes', 'depends_on', 'restart', 'errors', 'warnings', 'status'];
  const rows = parsed.services.map((s) => [
    s.index,
    s.name,
    s.image,
    s.ports.map((p) => p.raw).join('; '),
    s.networks.join('; '),
    s.volumes.map((v) => v.raw).join('; '),
    s.dependsOn.map((d) => d.target).join('; '),
    s.restart,
    s.errorCount,
    s.warningCount,
    s.status,
  ].map(csvCell).join(','));
  return [header.join(','), ...rows].join('\n') + '\n';
}

module.exports = {
  parseYaml,
  parseComposeFile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildArchitectureMarkdown,
  buildInventoryCsv,
};
