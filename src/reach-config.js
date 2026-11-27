'use strict';
module.exports = {
  prefix: 'zovoSonarview',
  triesKey: 'zovoSonarview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSastConfig', title: 'Audit SAST & scanner security', command: 'zovoSonarview.auditSastConfig' },
    { id: 'diffSastConfigs', title: 'Compare two SAST configs', command: 'zovoSonarview.diffSastConfigs' },
    { id: 'exportSastInventory', title: 'Export SAST config inventory', command: 'zovoSonarview.exportSastInventory' },
  ],
};
