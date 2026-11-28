'use strict';
module.exports = {
  prefix: 'zovoNpmrcYarnrc',
  triesKey: 'zovoNpmrcYarnrc.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditNpmrcYarnrc', title: 'Audit NPMRC & Yarnrc config', command: 'zovoNpmrcYarnrc.auditNpmrcYarnrc' },
    { id: 'diffNpmrcYarnrc', title: 'Compare two NPMRC configs', command: 'zovoNpmrcYarnrc.diffNpmrcYarnrc' },
    { id: 'exportNpmrcInventory', title: 'Export NPMRC config report', command: 'zovoNpmrcYarnrc.exportNpmrcInventory' },
  ],
};
