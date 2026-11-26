'use strict';
module.exports = {
  prefix: 'zovoCompose',
  triesKey: 'zovoCompose.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditCompose', title: 'Audit Docker Compose security and ports', command: 'zovoCompose.auditCompose' },
    { id: 'diffCompose', title: 'Compare two Docker Compose files', command: 'zovoCompose.diffCompose' },
    { id: 'exportArchitecture', title: 'Export Compose diagram and service inventory', command: 'zovoCompose.exportArchitecture' },
  ],
};
