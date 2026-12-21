'use strict';

const { expect } = require('chai');
const { LOGIN_FAILURE_HINTS } = require('./apiErrors');
const { healthFindings, isDisconnected } = require('./health');

describe('healthFindings', () => {
  const oven = { subject: 'electrolux-aeg.0.oven', name: 'Backofen' };

  it('reports nothing when the adapter runs and every appliance is connected', () => {
    expect(healthFindings({ appliances: [{ ...oven, connectionState: 'connected' }] })).to.deep.equal([]);
    expect(healthFindings({})).to.deep.equal([]);
  });

  for (const problem of /** @type {const} */ (['brand', 'credentials'])) {
    it('reports the configuration problem ' + problem + ' as an error in the area config', () => {
      const [finding, ...rest] = healthFindings({ configProblem: problem });
      expect(rest).to.deep.equal([]);
      expect(finding).to.include({ check: 'config', severity: 'error', lens: 'config' });
      expect(finding.subject).to.equal(undefined);
      expect(finding.message.en).to.be.a('string').and.not.equal('');
      expect(finding.message.de).to.be.a('string').and.not.equal('');
    });
  }

  for (const [problem, lens] of /** @type {const} */ ([
    ['rejected', 'config'],
    ['failed', 'config'],
    ['unreachable', 'running'],
    ['incomplete', 'running'],
    ['sessionRejected', 'running'],
  ])) {
    it('reports the login problem ' + problem + ' as an error in the area ' + lens, () => {
      const [finding, ...rest] = healthFindings({ loginProblem: problem });
      expect(rest).to.deep.equal([]);
      expect(finding).to.include({ check: 'login', severity: 'error', lens: lens });
      expect(finding.message.en).to.match(/restart the instance/i);
      expect(finding.message.de).to.match(/neu starten/);
    });
  }

  it('gives the same English text as the log for a refused login', () => {
    for (const problem of /** @type {const} */ (['rejected', 'failed', 'unreachable'])) {
      expect(healthFindings({ loginProblem: problem })[0].message.en).to.equal(LOGIN_FAILURE_HINTS[problem]);
    }
  });

  it('ignores a problem it has no text for instead of sending an empty finding', () => {
    expect(healthFindings(/** @type {any} */ ({ configProblem: 'toString', loginProblem: 'ok' }))).to.deep.equal([]);
  });

  it('names every disconnected appliance and leaves out the others', () => {
    const findings = healthFindings({
      appliances: [
        { ...oven, connectionState: 'disconnected' },
        { subject: 'electrolux-aeg.0.washer', name: 'Waschmaschine', connectionState: 'connected' },
        { subject: 'electrolux-aeg.0.dryer', name: 'Trockner', connectionState: 'Disconnected' },
      ],
    });

    expect(findings.map(finding => finding.subject)).to.deep.equal(['electrolux-aeg.0.oven', 'electrolux-aeg.0.dryer']);
    expect(findings[0]).to.include({ check: 'applianceOffline', severity: 'warning', lens: 'devices' });
    expect(findings[0].message.en).to.contain("'Backofen'");
    expect(findings[1].message.de).to.contain("'Trockner'");
  });

  it('puts the configuration and login problem before the appliances', () => {
    const findings = healthFindings({
      configProblem: 'credentials',
      loginProblem: 'rejected',
      appliances: [{ ...oven, connectionState: 'disconnected' }],
    });

    expect(findings.map(finding => finding.check)).to.deep.equal(['config', 'login', 'applianceOffline']);
  });
});

describe('isDisconnected', () => {
  for (const value of ['disconnected', 'DISCONNECTED', ' Disconnected ']) {
    it('counts ' + JSON.stringify(value) + ' as offline', () => {
      expect(isDisconnected(value)).to.equal(true);
    });
  }

  // An unknown or missing value is not reported: a false alarm on the page "Health" would
  // teach the user to ignore it.
  for (const value of ['connected', 'Connected', '', 'unknown', 'not disconnected', undefined, null, false, 0, {}]) {
    it('does not count ' + JSON.stringify(value) + ' as offline', () => {
      expect(isDisconnected(value)).to.equal(false);
    });
  }
});
