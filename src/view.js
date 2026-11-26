'use strict';
// View model for Docker Compose Graph Viewer: pagination, search/filter, graph edges, matrix and findings.

class ComposeViewModel {
  constructor(parsed, name, fileSize) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.filter = { text: '', status: '' };
    this.filtered = parsed.services.slice();
  }

  summary() {
    const s = this.parsed.stats;
    return {
      name: this.name,
      fileSize: this.fileSize,
      composeVersion: this.parsed.composeVersion,
      serviceCount: s.serviceCount,
      edgeCount: s.edgeCount,
      networkCount: s.networkCount,
      volumeCount: s.volumeCount,
      portCollisionCount: s.portCollisionCount,
      errorCount: s.errorCount,
      warningCount: s.warningCount,
      edges: this.parsed.edges.slice(0, 300),
      networkRows: this.parsed.networkRows.slice(0, 200),
      volumeRows: this.parsed.volumeRows.slice(0, 200),
      portCollisions: this.parsed.portCollisions.slice(0, 100),
      findings: this.parsed.findings.slice(0, 400),
    };
  }

  totalCount() {
    return this.parsed.services.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const status = f && typeof f.status === 'string' ? f.status.trim() : '';
    this.filter = { text, status };
    this.filtered = this.parsed.services.filter((srv) => {
      if (status === 'error' && srv.status !== 'error') return false;
      if (status === 'warning' && srv.status !== 'warning') return false;
      if (status === 'ok' && srv.status !== 'ok') return false;
      if (text) {
        const hay = `${srv.name} ${srv.image} ${srv.networks.join(' ')} ${srv.ports.map((p) => p.raw).join(' ')} ${srv.dependsOn.map((d) => d.target).join(' ')}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n).map((s) => ({
      index: s.index,
      name: s.name,
      image: s.image,
      ports: s.ports.map((p) => p.raw).join(', ') || '-',
      dependsOn: s.dependsOn.map((d) => d.target).join(', ') || '-',
      networks: s.networks.join(', ') || '-',
      errorCount: s.errorCount,
      warningCount: s.warningCount,
      status: s.status,
      line: s.line,
    }));
  }

  detail(index) {
    const s = this.parsed.services.find((x) => x.index === index) || this.parsed.services[0] || null;
    if (!s) return null;
    return {
      index: s.index,
      name: s.name,
      image: s.image,
      restart: s.restart,
      user: s.user,
      privileged: s.privileged,
      networkMode: s.networkMode,
      line: s.line,
      ports: s.ports,
      dependsOn: s.dependsOn,
      networks: s.networks,
      volumes: s.volumes,
      env: s.env,
      errorCount: s.errorCount,
      warningCount: s.warningCount,
      status: s.status,
      findings: s.findings,
      rawYaml: s.rawYaml,
    };
  }
}

module.exports = { ComposeViewModel };
