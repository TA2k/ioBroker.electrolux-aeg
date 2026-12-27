'use strict';

// Replay of the whole adapter flow against the captured oven fixtures, without a
// cloud account or a running js-controller. See test/fakeAdapter.js.

const fs = require('node:fs');
const path = require('node:path');
const { expect } = require('chai');
const { createTestAdapter, doubleOven, washer, RAW_ID, SAFE_ID, status } = require('./test/fakeAdapter');

/**
 * The adapter only reads `val` and `ack`; the rest of ioBroker.State is not part of the replay.
 *
 * @param {any} val
 * @param {boolean} ack
 * @returns {ioBroker.State}
 */
function state(val, ack) {
  return /** @type {any} */ ({ val: val, ack: ack });
}

/**
 * @param {Array<{method: string, url: string, data: any}>} requests
 * @param {string} fragment
 */
function requestsTo(requests, fragment) {
  return requests.filter((request) => request.url.includes(fragment));
}

describe('adapter flow with the live oven fixtures', () => {
  describe('startup', () => {
    it('logs in and reports the connection when no session is stored', async () => {
      const { adapter, requests } = createTestAdapter();

      await adapter.onReady();

      expect(requestsTo(requests, 'accounts.login')).to.have.length(1);
      expect(await adapter.getStateAsync('info.connection')).to.deep.equal({ val: true, ack: true });
    });

    it('reuses a stored session and still reports the connection', async () => {
      const first = createTestAdapter();
      await first.adapter.onReady();
      expect(fs.existsSync(path.join(first.dataDir, 'session.json'))).to.equal(true);

      // Second start of the same instance: same data directory, stored token still valid.
      const { adapter, requests } = createTestAdapter();
      fs.copyFileSync(path.join(first.dataDir, 'session.json'), path.join(adapter.dataDir(), 'session.json'));

      await adapter.onReady();

      expect(requestsTo(requests, 'accounts.login')).to.have.length(0);
      expect(await adapter.getStateAsync('info.connection')).to.deep.equal({ val: true, ack: true });
    });

    it('keeps the connection down when the login fails', async () => {
      const { adapter } = createTestAdapter({
        routes: { 'accounts.login': Object.assign(new Error('login rejected'), { response: { status: 403, data: {} } }) },
      });

      await adapter.onReady();

      expect(await adapter.getStateAsync('info.connection')).to.deep.equal({ val: false, ack: true });
    });
  });

  describe('answers the cloud sends but the adapter cannot use', () => {
    /**
     * @param {any} adapter
     */
    function log(adapter) {
      return /** @type {any} */ (adapter).logs.join(' ');
    }

    it('stops the login when the answer carries no session', async () => {
      // What Gigya sends for a wrong user name or password: a body, not a rejection.
      const { adapter, requests } = createTestAdapter({
        routes: { 'accounts.login': { errorCode: 403042, errorMessage: 'invalid loginID or password' } },
      });

      await adapter.onReady();

      expect(log(adapter)).to.contain('the answer carries no session');
      expect(log(adapter)).to.contain('Login rejected: email or password is wrong');
      expect(requestsTo(requests, 'accounts.getJWT')).to.have.length(0);
      expect(await adapter.getStateAsync('info.connection')).to.deep.equal({ val: false, ack: true });
    });

    it('says what to check when the login is refused as a 403', async () => {
      const failure = Object.assign(new Error('Request failed with status code 403'), {
        response: { status: 403, data: { errorCode: 403042, errorMessage: 'invalid loginID or password' } },
      });
      const { adapter, requests } = createTestAdapter({ routes: { 'accounts.login': failure } });

      await adapter.onReady();

      expect(log(adapter)).to.contain('Login rejected: email or password is wrong');
      expect(log(adapter)).to.contain('then restart the instance');
      expect(requestsTo(requests, 'accounts.getJWT')).to.have.length(0);
    });

    it('tells a login without answer apart from wrong credentials', async () => {
      const failure = Object.assign(new Error('timeout of 30000ms exceeded'), { code: 'ECONNABORTED' });
      const { adapter } = createTestAdapter({ routes: { 'accounts.login': failure } });

      await adapter.onReady();

      expect(log(adapter)).to.contain('the account service did not answer');
      expect(log(adapter)).to.not.contain('Login rejected');
    });

    it('names another account problem when the error code is not about the password', async () => {
      const { adapter } = createTestAdapter({ routes: { 'accounts.login': { errorCode: 206002, errorMessage: 'Account Pending Verification' } } });

      await adapter.onReady();

      expect(log(adapter)).to.contain('for a reason other than the password');
    });

    it('says what to do when the login token request fails', async () => {
      const { adapter } = createTestAdapter({ routes: { 'accounts.getJWT': new Error('socket hang up') } });

      await adapter.onReady();

      expect(log(adapter)).to.contain('handed out no login token');
      expect(await adapter.getStateAsync('info.connection')).to.deep.equal({ val: false, ack: true });
    });

    it('stops the login when the answer carries no id_token', async () => {
      const { adapter, requests } = createTestAdapter({ routes: { 'accounts.getJWT': { errorCode: 400006 } } });

      await adapter.onReady();

      expect(log(adapter)).to.contain('no id_token');
      expect(requestsTo(requests, 'authorization/api/v1/token')).to.have.length(0);
      expect(await adapter.getStateAsync('info.connection')).to.deep.equal({ val: false, ack: true });
    });

    it('stops the login when the token exchange carries no access token', async () => {
      const { adapter } = createTestAdapter({ routes: { 'authorization/api/v1/token': { message: 'no' } } });

      await adapter.onReady();

      expect(log(adapter)).to.contain('no access token');
      expect(await adapter.getStateAsync('info.connection')).to.deep.equal({ val: false, ack: true });
    });

    it('builds no device tree from a list that cannot be read', async () => {
      const { adapter } = createTestAdapter({ routes: { 'api-federation': { message: 'nothing here' } } });

      await adapter.onReady();

      expect(log(adapter)).to.contain('no applianceDataResults');
      expect(await adapter.getObjectAsync(SAFE_ID)).to.equal(null);
    });

    it('keeps the appliances of the last run when a later list cannot be read', async () => {
      const { adapter, routes } = createTestAdapter();
      await adapter.onReady();
      expect(await adapter.getObjectAsync(SAFE_ID)).to.not.equal(null);

      routes['api-federation'] = /** @type {any} */ ({ message: 'nothing here' });
      await adapter.getDeviceList();

      expect(log(adapter)).to.contain('no applianceDataResults');
      expect(await adapter.getObjectAsync(SAFE_ID)).to.not.equal(null);
      expect(/** @type {any} */ (adapter).deviceArray).to.deep.equal([RAW_ID]);
    });

    it('fetches the list again on the next poll when the first answer could not be read', async () => {
      const { adapter, routes } = createTestAdapter({ routes: { 'api-federation': { message: 'nothing here' } } });
      await adapter.onReady();
      expect(await adapter.getObjectAsync(SAFE_ID)).to.equal(null);

      routes['api-federation'] = { applianceDataResults: [status] };
      // `timers` is the recorder of the fake adapter; the poll is the one armed with the interval.
      const poll = /** @type {any} */ (adapter).timers.find((/** @type {any} */ timer) => timer.ms === 10 * 60 * 1000);
      await poll.handler();

      expect(await adapter.getObjectAsync(SAFE_ID)).to.not.equal(null);
    });

    it('skips an appliance without an id and keeps the others', async () => {
      const { adapter } = createTestAdapter({
        routes: { 'api-federation': { applianceDataResults: [{ applianceData: { applianceName: 'ghost' } }, status] } },
      });

      await adapter.onReady();

      expect(log(adapter)).to.contain('Skipped an appliance without an applianceId');
      expect(/** @type {any} */ (await adapter.getObjectAsync(SAFE_ID)).common.name).to.equal('Backofen');
    });
  });

  describe('configuration', () => {
    it('falls back to the default interval when the value is not a number', async () => {
      // NaN passes every comparison, so without the check it would reach
      // setTimeout(NaN) and reschedule itself without pause.
      const { adapter } = createTestAdapter({ config: { interval: 'every now and then' } });

      await adapter.onReady();

      expect(adapter.config.interval).to.equal(10);
    });

    it('clamps an interval outside the bounds of the admin page', async () => {
      const low = createTestAdapter({ config: { interval: 0.1 } }).adapter;
      const high = createTestAdapter({ config: { interval: 99999 } }).adapter;

      await low.onReady();
      await high.onReady();

      expect(low.config.interval).to.equal(1);
      expect(high.config.interval).to.equal(24 * 60);
    });

    it('refuses to start on an unknown appliance brand instead of throwing later', async () => {
      const { adapter, requests } = createTestAdapter({ config: { type: 'miele' } });

      await adapter.onReady();

      expect(requests).to.have.length(0);
      expect(/** @type {any} */ (adapter).logs.join(' ')).to.contain('Unknown appliance brand "miele"');
    });

    it('watches the control and remote states only, not everything it writes itself', async () => {
      const { adapter } = createTestAdapter();

      await adapter.onReady();

      expect(/** @type {any} */ (adapter).subscriptions).to.deep.equal(['*.control.*', '*.remote.*']);
    });

    it('never writes the password or a token into the log when a request fails', async () => {
      // What an axios error really carries: the request, headers and body included.
      const failure = Object.assign(new Error('Request failed with status code 403'), {
        config: {
          url: 'https://accounts.eu1.gigya.com/accounts.login',
          headers: { Authorization: 'Bearer access-token' },
          data: { loginID: 'user@example.com', password: 'secret' },
        },
        response: { status: 403, data: { errorMessage: 'invalid loginID or password' } },
      });
      const { adapter } = createTestAdapter({ routes: { 'accounts.login': failure } });

      await adapter.onReady();

      const log = /** @type {any} */ (adapter).logs.join(' ');
      expect(log).to.contain('Login request failed');
      expect(log).to.contain('403');
      expect(log).to.not.contain('secret');
      expect(log).to.not.contain('Bearer');
    });
  });

  describe('findings for the page "Health" of admin', () => {
    /**
     * @param {any} adapter
     * @returns {Promise<any[]>}
     */
    async function getHealth(adapter) {
      const before = adapter.sent.length;
      await adapter.onMessage({ command: 'getHealth', message: { lang: 'de' }, from: 'system.adapter.admin.0', callback: { id: 7 } });
      expect(adapter.sent).to.have.length(before + 1);
      return adapter.sent[before];
    }

    it('reports nothing after a normal start', async () => {
      const { adapter } = createTestAdapter();
      await adapter.onReady();

      expect(await getHealth(adapter)).to.deep.equal([]);
    });

    it('reports wrong credentials until a later login succeeds', async () => {
      const { adapter, routes } = createTestAdapter({ routes: { 'accounts.login': { errorCode: 403042 } } });
      await adapter.onReady();

      const findings = await getHealth(adapter);
      expect(findings).to.have.length(1);
      expect(findings[0]).to.include({ check: 'login', severity: 'error', lens: 'config' });
      expect(findings[0].message.en).to.contain('Login rejected');

      routes['accounts.login'] = { sessionInfo: { sessionToken: 't', sessionSecret: Buffer.from('s').toString('base64') } };
      await /** @type {any} */ (adapter).login();
      expect(await getHealth(adapter)).to.deep.equal([]);
    });

    it('reports a login that stopped after the password was accepted', async () => {
      const { adapter } = createTestAdapter({ routes: { 'authorization/api/v1/token': new Error('socket hang up') } });
      await adapter.onReady();

      expect((await getHealth(adapter)).map(finding => finding.message.en)).to.deep.equal([
        'The account service accepted the password, but the cloud handed out no token. Restart the instance; if this repeats, the log shows the answer of the cloud.',
      ]);
    });

    it('reports a missing password without asking the cloud', async () => {
      const { adapter, requests } = createTestAdapter({ config: { password: '' } });
      await adapter.onReady();

      const findings = await getHealth(adapter);
      expect(findings.map(finding => finding.check)).to.deep.equal(['config']);
      expect(findings[0].message.en).to.contain('password is missing');
      expect(requests).to.have.length(0);
    });

    it('reports a session the cloud rejects, and drops it after a working refresh', async () => {
      const { adapter, routes: knownRoutes } = createTestAdapter();
      const routes = /** @type {any} */ (knownRoutes);
      await adapter.onReady();
      const token = routes['authorization/api/v1/token'];

      routes['authorization/api/v1/token'] = Object.assign(new Error('Request failed with status code 401'), { response: { status: 401, data: {} } });
      await /** @type {any} */ (adapter).refreshToken();
      const findings = await getHealth(adapter);
      expect(findings).to.have.length(1);
      expect(findings[0]).to.include({ check: 'login', lens: 'running' });
      expect(findings[0].message.en).to.contain('no longer accepts the session');

      routes['authorization/api/v1/token'] = token;
      await /** @type {any} */ (adapter).refreshToken();
      expect(await getHealth(adapter)).to.deep.equal([]);
    });

    it('does not report a refresh that failed for a passing reason', async () => {
      const { adapter, routes: knownRoutes } = createTestAdapter();
      const routes = /** @type {any} */ (knownRoutes);
      await adapter.onReady();

      routes['authorization/api/v1/token'] = Object.assign(new Error('timeout'), { code: 'ECONNABORTED' });
      await /** @type {any} */ (adapter).refreshToken();
      routes['authorization/api/v1/token'] = Object.assign(new Error('Too Many Requests'), { response: { status: 429, data: {} } });
      await /** @type {any} */ (adapter).refreshToken();

      expect(await getHealth(adapter)).to.deep.equal([]);
    });

    it('names an appliance while the cloud reports it disconnected', async () => {
      const { adapter, routes } = createTestAdapter();
      await adapter.onReady();

      routes.appliance = { ...status, connectionState: 'disconnected' };
      await adapter.updateDevices();
      const findings = await getHealth(adapter);
      expect(findings).to.have.length(1);
      expect(findings[0]).to.include({ check: 'applianceOffline', severity: 'warning', lens: 'devices', subject: 'electrolux-aeg.0.' + SAFE_ID });
      expect(findings[0].message.en).to.contain("'Backofen'");

      routes.appliance = { ...status, connectionState: 'connected' };
      await adapter.updateDevices();
      expect(await getHealth(adapter)).to.deep.equal([]);
    });

    it('keeps the last connection state when a push does not carry one', async () => {
      const { adapter, routes } = createTestAdapter();
      await adapter.onReady();
      routes.appliance = { ...status, connectionState: 'disconnected' };
      await adapter.updateDevices();

      await /** @type {any} */ (adapter).handleWebSocketMessage(
        JSON.stringify({ Payload: { Appliances: [{ ApplianceId: RAW_ID, Metrics: [{ Name: 'displayTemperatureC', Value: 40 }] }] } }),
      );

      expect((await getHealth(adapter)).map(finding => finding.check)).to.deep.equal(['applianceOffline']);
    });

    it('does not track appliances outside the appliance list', async () => {
      const { adapter } = createTestAdapter();
      await adapter.onReady();

      await /** @type {any} */ (adapter).handleWebSocketMessage(JSON.stringify({ applianceId: 'stranger', connectionState: 'disconnected' }));

      expect(/** @type {any} */ (adapter).connectionStates).to.not.have.property('stranger');
      expect(await getHealth(adapter)).to.deep.equal([]);
    });

    it('answers nothing to a getHealth without callback', async () => {
      const { adapter } = createTestAdapter();
      await adapter.onReady();

      await /** @type {any} */ (adapter).onMessage({ command: 'getHealth', message: { lang: 'en' } });

      expect(/** @type {any} */ (adapter).sent).to.have.length(0);
    });
  });

  describe('login test from the settings page', () => {
    /**
     * @param {any} adapter
     * @param {unknown} message
     * @param {string} [command]
     */
    async function ask(adapter, message, command = 'testLogin') {
      await adapter.onMessage({ command, message, from: 'system.adapter.admin.0', callback: { id: 1 } });
      return adapter.sent[adapter.sent.length - 1];
    }
    const valid = { username: ' typed@example.com ', password: 'typed', type: 'electrolux' };

    it('accepts working credentials with the values and the app typed into the page', async () => {
      const { adapter, requests } = createTestAdapter();

      expect(await ask(adapter, valid)).to.deep.equal({ result: 'Email and password are correct. Save and close to start the adapter.' });
      const login = requestsTo(requests, 'accounts.login')[0];
      expect(login.data).to.include({ loginID: 'typed@example.com', password: 'typed', apiKey: '4_JZvZObbVWc1YROHF9e6y8A' });
    });

    it('answers a working login in the system language', async () => {
      const { adapter } = createTestAdapter();
      /** @type {any} */ (adapter).systemLanguage = 'de';

      expect(await ask(adapter, valid)).to.deep.equal({
        result: 'E-Mail und Passwort sind richtig. Speichern und schließen, um den Adapter zu starten.',
      });
    });

    for (const language of ['xx', '../../package', 'DE', 42]) {
      it('falls back to English for the system language ' + JSON.stringify(language), async () => {
        const { adapter } = createTestAdapter();
        /** @type {any} */ (adapter).systemLanguage = language;

        expect(await ask(adapter, valid)).to.deep.equal({ result: 'Email and password are correct. Save and close to start the adapter.' });
      });
    }

    it('reports rejected credentials without logging the password', async () => {
      const failure = Object.assign(new Error('Request failed with status code 403'), {
        response: { status: 403, data: { errorCode: 403042, errorMessage: 'invalid loginID or password' } },
      });
      const { adapter } = createTestAdapter({ routes: { 'accounts.login': failure } });

      expect(await ask(adapter, { ...valid, password: 'wrong-pass' })).to.deep.equal({ error: 'loginRejected' });
      expect(/** @type {any} */ (adapter).logs.join(' ')).to.not.contain('wrong-pass');
    });

    it('reports another account problem and a missing answer apart', async () => {
      const pending = createTestAdapter({ routes: { 'accounts.login': { errorCode: 206002 } } });
      expect(await ask(pending.adapter, valid)).to.deep.equal({ error: 'loginFailed' });
      const offline = createTestAdapter({ routes: { 'accounts.login': Object.assign(new Error('timeout'), { code: 'ECONNABORTED' }) } });
      expect(await ask(offline.adapter, valid)).to.deep.equal({ error: 'loginUnreachable' });
      expect(/** @type {any} */ (offline.adapter).loginTestRunning).to.equal(false);
    });

    for (const [name, message] of /** @type {[string, unknown][]} */ ([
      ['no message', undefined],
      ['a string message', 'user@example.com'],
      ['an empty email', { ...valid, username: '  ' }],
      ['no password', { username: 'a@b.c', type: 'aeg' }],
      ['a numeric password', { ...valid, password: 1234 }],
      ['an unknown app', { ...valid, type: 'miele' }],
      ['an inherited property as app', { ...valid, type: 'toString' }],
      ['an overlong email', { ...valid, username: 'a'.repeat(255) }],
      ['an overlong password', { ...valid, password: 'x'.repeat(1025) }],
    ])) {
      it('refuses ' + name + ' without calling the cloud', async () => {
        const { adapter, requests } = createTestAdapter();

        expect(await ask(adapter, message)).to.deep.equal({ error: 'loginMissing' });
        expect(requests).to.have.length(0);
      });
    }

    it('accepts the longest allowed email and password', async () => {
      const { adapter } = createTestAdapter();

      expect(await ask(adapter, { ...valid, username: 'a'.repeat(254), password: 'x'.repeat(1024) })).to.deep.equal({ result: 'Email and password are correct. Save and close to start the adapter.' });
    });

    it('runs one test at a time', async () => {
      const { adapter } = createTestAdapter();
      /** @type {(value: any) => void} */
      let release = () => {};
      const client = /** @type {any} */ (adapter).requestClient;
      /** @type {any} */ (adapter).requestClient = () => new Promise((resolve) => (release = resolve));
      const first = /** @type {any} */ (adapter).onMessage({ command: 'testLogin', message: valid, from: 'admin', callback: { id: 1 } });

      expect(await ask(adapter, valid)).to.deep.equal({ error: 'loginBusy' });
      release({ status: 200, data: { sessionInfo: { sessionToken: 't', sessionSecret: 's' } } });
      await first;
      expect(/** @type {any} */ (adapter).sent.at(-1)).to.deep.equal({ result: 'Email and password are correct. Save and close to start the adapter.' });
      /** @type {any} */ (adapter).requestClient = client;
    });

    it('ignores other commands and messages without callback', async () => {
      const { adapter, requests } = createTestAdapter();

      await ask(adapter, valid, 'other');
      await /** @type {any} */ (adapter).onMessage({ command: 'testLogin', message: valid });
      expect(/** @type {any} */ (adapter).sent).to.have.length(0);
      expect(requests).to.have.length(0);
    });

    it('leaves the running session and the connection state alone', async () => {
      const { adapter } = createTestAdapter();
      await adapter.onReady();
      const session = /** @type {any} */ (adapter).session;
      const connection = await adapter.getStateAsync('info.connection');

      await ask(adapter, { ...valid, username: 'other@example.com' });
      expect(/** @type {any} */ (adapter).session).to.equal(session);
      expect(await adapter.getStateAsync('info.connection')).to.deep.equal(connection);
    });
  });

  describe('shutdown', () => {
    it('does not revoke a token it never had', async () => {
      const { adapter, requests } = createTestAdapter({ config: { username: '', password: '' } });

      await adapter.onReady();
      await new Promise((resolve) => adapter.onUnload(() => resolve(null)));

      expect(requestsTo(requests, 'token/revoke')).to.have.length(0);
    });

    it('keeps the session for the next start instead of revoking it', async () => {
      const { adapter, requests, dataDir } = createTestAdapter();

      await adapter.onReady();
      await new Promise((resolve) => adapter.onUnload(() => resolve(null)));

      expect(requestsTo(requests, 'token/revoke')).to.have.length(0);
      expect(fs.existsSync(path.join(dataDir, 'session.json'))).to.equal(true);
    });
  });

  describe('object tree', () => {
    /** @type {any} */
    let adapter;

    before(async () => {
      adapter = createTestAdapter().adapter;
      await adapter.onReady();
    });

    it('creates the device with the name reported by the cloud', async () => {
      const device = await adapter.getObjectAsync(SAFE_ID);
      expect(device.type).to.equal('device');
      expect(device.common.name).to.equal('Backofen');
    });

    it('creates a writable control state per writable capability', async () => {
      const light = await adapter.getObjectAsync(SAFE_ID + '.control.cavityLight');
      expect(light.common).to.include({ type: 'boolean', role: 'switch', write: true });
      const temperature = await adapter.getObjectAsync(SAFE_ID + '.control.targetTemperatureC');
      expect(temperature.common).to.include({ type: 'number', role: 'level.temperature', unit: '°C', write: true });
      // networkInterface carries the command that unregisters the appliance.
      expect(await adapter.getObjectAsync(SAFE_ID + '.control.networkInterface_startUpCommand')).to.equal(null);
    });

    it('mirrors the reported values into the control states', async () => {
      expect(await adapter.getStateAsync(SAFE_ID + '.control.targetTemperatureC')).to.deep.equal({
        val: 150,
        ack: true,
      });
      expect(await adapter.getStateAsync(SAFE_ID + '.control.cavityLight')).to.deep.equal({ val: false, ack: true });
    });

    it('mirrors an ON/OFF capability the oven reports as a boolean', async () => {
      // The live oven reports `cavityLight: true`, not the literal `ON` of the
      // capability, so the string mapping must not turn a lit oven into `false`.
      const lit = JSON.parse(JSON.stringify(status));
      lit.properties.reported.cavityLight = true;
      const { adapter: withLight } = createTestAdapter({
        routes: { 'api-federation': { applianceDataResults: [lit] }, appliance: lit },
      });

      await withLight.onReady();

      expect(await withLight.getStateAsync(SAFE_ID + '.control.cavityLight')).to.deep.equal({ val: true, ack: true });
    });

    it('writes the derived states for an idle oven', async () => {
      expect(await adapter.getStateAsync(SAFE_ID + '.status.running')).to.deep.equal({ val: false, ack: true });
      expect(await adapter.getStateAsync(SAFE_ID + '.status.finishTime')).to.deep.equal({ val: null, ack: true });
      // The remaining time is not derived, the raw value carries it.
      expect(await adapter.getObjectAsync(SAFE_ID + '.status.timeToEndMinutes')).to.equal(null);
      expect(await adapter.getObjectAsync(SAFE_ID + '.status.properties.reported.timeToEnd')).to.not.equal(null);
      expect(await adapter.getStateAsync(SAFE_ID + '.status.cycleFinished')).to.deep.equal({ val: false, ack: true });
    });

    it('initializes a control state the appliance never reports', async () => {
      // The oven only reports `targetFoodProbeTemperatureC` with a probe plugged in,
      // so nothing mirrors it. It must still read as a written, empty state instead
      // of one the adapter never touched.
      expect(await adapter.getStateAsync(SAFE_ID + '.control.targetFoodProbeTemperatureC')).to.deep.equal({
        val: null,
        ack: true,
      });
    });

    it('keeps the empty and frozen shadow halves out of the tree', async () => {
      const withMetadata = JSON.parse(JSON.stringify(status));
      // The device list fills metadata, the per appliance poll does not.
      withMetadata.properties.metadata = { doorState: { timestamp: 1788343012 } };
      const { adapter: fresh } = createTestAdapter({
        routes: { 'api-federation': { applianceDataResults: [withMetadata] }, appliance: withMetadata },
      });
      // Left behind by a version that still parsed the metadata: json2iob creates
      // the channel above every state it writes.
      await fresh.extendObject(SAFE_ID + '.status.properties.metadata', {
        type: 'channel',
        common: { name: 'metadata' },
        native: {},
      });
      await fresh.extendObject(SAFE_ID + '.status.properties.metadata.doorState.timestamp', {
        type: 'state',
        common: { name: 'timestamp', type: 'number', role: 'value', read: true, write: false },
        native: {},
      });

      await fresh.onReady();

      expect(await fresh.getObjectAsync(SAFE_ID + '.status.properties.metadata')).to.equal(null);
      // desired and metadataDesired are empty in every payload of both endpoints.
      expect(await fresh.getObjectAsync(SAFE_ID + '.status.properties.desired')).to.equal(null);
      expect(await fresh.getObjectAsync(SAFE_ID + '.status.properties.metadataDesired')).to.equal(null);
      expect(await fresh.getObjectAsync(SAFE_ID + '.status.properties.metadata.doorState.timestamp')).to.equal(null);
    });

    it('stamps a value that changed during a restart with the moment the oven changed it', async () => {
      const shadow = JSON.parse(JSON.stringify(status));
      shadow.properties.reported.doorState = 'CLOSED';
      shadow.properties.metadata = { doorState: { timestamp: 1788343012 } };
      const { adapter: restarted } = createTestAdapter({
        routes: { 'api-federation': { applianceDataResults: [shadow] }, appliance: shadow },
      });
      // What the previous run left behind: the door was open when the adapter stopped.
      restarted.setState(SAFE_ID + '.status.properties.reported.doorState', 'OPEN', true);

      await restarted.onReady();

      const state = await restarted.getStateAsync(SAFE_ID + '.status.properties.reported.doorState');
      // The parser writes the same value again right after and moves ts to now, but
      // lc stays where the stamp put it: the change lands in the history at 09:56:52
      // instead of at the start of the adapter.
      expect(state).to.deep.include({ val: 'CLOSED', ack: true, lc: 1788343012000 });
    });

    it('leaves a state the previous run never wrote to the poll', async () => {
      const shadow = JSON.parse(JSON.stringify(status));
      shadow.properties.metadata = { doorState: { timestamp: 1788343012 } };
      const { adapter: fresh } = createTestAdapter({
        routes: { 'api-federation': { applianceDataResults: [shadow] }, appliance: shadow },
      });

      await fresh.onReady();

      const state = /** @type {any} */ (await fresh.getStateAsync(SAFE_ID + '.status.properties.reported.doorState'));
      expect(state.val).to.equal('CLOSED');
      expect(state.lc).to.equal(undefined);
    });

    it('adds role and unit to the reported values it knows', async () => {
      const temperature = await adapter.getObjectAsync(SAFE_ID + '.status.properties.reported.displayTemperatureC');
      expect(temperature.common).to.include({ role: 'value.temperature', unit: '°C' });
    });

    it('writes an enum of the capability document as one list state', async () => {
      const object = await adapter.getObjectAsync(SAFE_ID + '.capabilities.applianceState.values');
      expect(object.type).to.equal('state');
      expect(object.common).to.include({ type: 'string', role: 'json' });
      const state = await adapter.getStateAsync(SAFE_ID + '.capabilities.applianceState.values');
      expect(JSON.parse(String(state.val))).to.include.members(['RUNNING', 'READY_TO_START', 'END_OF_CYCLE']);
      // A map whose members carry overrides stays a channel.
      expect((await adapter.getObjectAsync(SAFE_ID + '.capabilities.program.values')).type).to.equal('channel');
    });

    it('replaces the empty channels an older version created for an enum', async () => {
      const { adapter: upgraded } = createTestAdapter();
      const stale = SAFE_ID + '.capabilities.doorState.values';
      // The shape an older version left behind, here and inside a trigger rule, whose
      // object id json2iob invents rather than deriving it from the payload.
      const staleTrigger = SAFE_ID + '.capabilities.applianceState.triggers01.action.executeCommand.values';
      for (const [channel, member] of [[stale, 'OPEN'], [staleTrigger, 'STOPRESET']]) {
        await upgraded.extendObject(channel, { type: 'channel', common: { name: 'values' }, native: {} });
        await upgraded.extendObject(channel + '.' + member, { type: 'channel', common: { name: member }, native: {} });
      }

      await upgraded.onReady();

      for (const [channel, member] of [[stale, 'OPEN'], [staleTrigger, 'STOPRESET']]) {
        expect(/** @type {any} */ (await upgraded.getObjectAsync(channel)).type, channel).to.equal('state');
        expect(await upgraded.getObjectAsync(channel + '.' + member), channel).to.equal(null);
      }
      // A map whose members carry their own settings keeps its channel and its states.
      expect(/** @type {any} */ (await upgraded.getObjectAsync(SAFE_ID + '.capabilities.program.values')).type).to.equal('channel');
      expect(await upgraded.getObjectAsync(SAFE_ID + '.capabilities.program.values.AUGRATIN.targetTemperatureC.max')).to.not.equal(null);
    });

    it('creates the remote buttons of the appliance', async () => {
      const start = await adapter.getObjectAsync(SAFE_ID + '.remote.START');
      expect(start.common).to.include({ type: 'boolean', role: 'button', write: true, read: false });
    });

    it('summarizes the alerts of an appliance without alerts', async () => {
      expect(await adapter.getStateAsync(SAFE_ID + '.status.activeAlertCount')).to.deep.equal({ val: 0, ack: true });
    });
  });

  describe('writing a control state', () => {
    it('sends the capability payload and confirms the state', async () => {
      const { adapter, requests } = createTestAdapter();
      await adapter.onReady();
      const id = adapter.namespace + '.' + SAFE_ID + '.control.targetTemperatureC';

      await adapter.onStateChange(id, state(200, false));

      const commands = requestsTo(requests, '/command?');
      expect(commands).to.have.length(1);
      expect(commands[0].method).to.equal('put');
      expect(commands[0].url).to.include(RAW_ID);
      expect(commands[0].data).to.deep.equal({ targetTemperatureC: 200 });
      expect(await adapter.getStateAsync(id)).to.deep.equal({ val: 200, ack: true });
    });

    it('translates a switch into the ON / OFF vocabulary of the appliance', async () => {
      const { adapter, requests } = createTestAdapter();
      await adapter.onReady();

      await adapter.onStateChange(adapter.namespace + '.' + SAFE_ID + '.control.cavityLight', state(true, false));

      expect(requestsTo(requests, '/command?')[0].data).to.deep.equal({ cavityLight: 'ON' });
    });

    it('sends the raw command name of a remote button', async () => {
      const { adapter, requests } = createTestAdapter();
      await adapter.onReady();

      await adapter.onStateChange(adapter.namespace + '.' + SAFE_ID + '.remote.START', state(true, false));

      expect(requestsTo(requests, '/command?')[0].data).to.deep.equal({ executeCommand: 'START' });
    });

    it('releases a button after the press instead of leaving it pressed', async () => {
      const { adapter } = createTestAdapter();
      await adapter.onReady();
      const button = adapter.namespace + '.' + SAFE_ID + '.remote.START';

      await adapter.onStateChange(button, state(true, false));

      expect(await adapter.getStateAsync(SAFE_ID + '.remote.START')).to.deep.equal({ val: false, ack: true });
    });

    it('releases the refresh button and polls the appliance again', async () => {
      const { adapter, requests } = createTestAdapter();
      await adapter.onReady();
      const before = requestsTo(requests, '/appliances/').length;

      await adapter.onStateChange(adapter.namespace + '.' + SAFE_ID + '.remote.Refresh', state(true, false));

      expect(requestsTo(requests, '/appliances/').length).to.be.greaterThan(before);
      expect(await adapter.getStateAsync(SAFE_ID + '.remote.Refresh')).to.deep.equal({ val: false, ack: true });
    });

    it('keeps a switch at the value that was written, it is a setting and not a press', async () => {
      const { adapter } = createTestAdapter();
      await adapter.onReady();

      await adapter.onStateChange(adapter.namespace + '.' + SAFE_ID + '.control.cavityLight', state(true, false));

      expect(await adapter.getStateAsync(SAFE_ID + '.control.cavityLight')).to.deep.equal({ val: true, ack: true });
    });

    it('ignores acknowledged values, so a poll does not trigger a command', async () => {
      const { adapter, requests } = createTestAdapter();
      await adapter.onReady();

      await adapter.onStateChange(adapter.namespace + '.' + SAFE_ID + '.control.cavityLight', state(true, true));

      expect(requestsTo(requests, '/command?')).to.have.length(0);
    });
  });
});

describe('shutdown while a token refresh is in flight', () => {
  it('does not start a socket and a timer that nothing will clean up', async () => {
    const { adapter, sockets } = createTestAdapter({ websocket: true });
    await adapter.onReady();
    const socketsBefore = sockets.length;
    /** @type {any} */ (adapter).timers.length = 0;

    // The refresh was already on its way when the adapter was told to stop.
    /** @type {any} */ (adapter).unloading = true;
    const result = await /** @type {any} */ (adapter).refreshToken();

    expect(result.ok).to.equal(true);
    expect(sockets).to.have.length(socketsBefore);
    expect(/** @type {any} */ (adapter).timers).to.have.length(0);
  });
});

describe('the WebSocket reconnect chain', () => {
  /**
   * The adapter arms the reconnect with a 5 s timer, so a pending timer of that
   * length is what "a reconnect was scheduled" looks like from the outside.
   *
   * @param {any} adapter
   */
  function reconnectsPending(adapter) {
    return /** @type {any} */ (adapter).timers.filter((/** @type {any} */ timer) => timer.ms === 5000).length;
  }

  it('reconnects after every close, not only after the first one', async () => {
    const { adapter, sockets } = createTestAdapter({ websocket: true });
    await adapter.onReady();
    expect(sockets).to.have.length(1);

    // The cloud drops the connection.
    sockets[0].emit('close');
    expect(reconnectsPending(adapter)).to.equal(1);

    // The reconnect runs and replaces the socket. The predecessor is closed on the
    // way, and that close must not count as a connection loss of its own.
    // `timers` is the recorder of the fake adapter, not part of the real base class.
    /** @type {any} */ (adapter).timers.pop().handler();
    expect(sockets).to.have.length(2);
    expect(sockets[0].closed).to.equal(true);
    expect(reconnectsPending(adapter)).to.equal(0);

    // The cloud drops the new connection too. This is the close that used to be
    // swallowed, leaving the adapter on a dead socket until the next restart.
    sockets[1].emit('close');
    expect(reconnectsPending(adapter)).to.equal(1);
  });

  /**
   * The error handler refreshes the token before it reconnects, so the assertions
   * have to wait for that promise chain to settle.
   */
  function settled() {
    return new Promise((resolve) => setImmediate(resolve));
  }

  it('refreshes the token when the upgrade is answered with a 403', async () => {
    const { adapter, requests, sockets } = createTestAdapter({ websocket: true });
    await adapter.onReady();
    const tokensBefore = requestsTo(requests, 'authorization/api/v1/token').length;

    // What the cloud sends once the access token has expired: the upgrade is
    // rejected, and reconnecting with the same token would only repeat it.
    sockets[0].emit('error', new Error('Unexpected server response: 403'));
    await settled();

    expect(requestsTo(requests, 'authorization/api/v1/token')).to.have.length(tokensBefore + 1);
    // The refresh reconnects on its own - no 5 s retry with the dead token was armed.
    expect(sockets).to.have.length(2);
    expect(reconnectsPending(adapter)).to.equal(0);
  });

  it('does not re-authenticate twice in a row for the same dead socket', async () => {
    const { adapter, requests, sockets } = createTestAdapter({ websocket: true });
    await adapter.onReady();
    sockets[0].emit('error', new Error('Unexpected server response: 403'));
    await settled();
    const tokensAfterFirst = requestsTo(requests, 'authorization/api/v1/token').length;

    // A 403 that survives a fresh token is not a token problem; the plain reconnect
    // has to take over instead of asking the auth endpoint every five seconds.
    sockets[1].emit('error', new Error('Unexpected server response: 403'));
    await settled();

    expect(requestsTo(requests, 'authorization/api/v1/token')).to.have.length(tokensAfterFirst);
    expect(reconnectsPending(adapter)).to.equal(1);
  });

  it('reconnects without a refresh for an error that is not an auth failure', async () => {
    const { adapter, requests, sockets } = createTestAdapter({ websocket: true });
    await adapter.onReady();
    const tokensBefore = requestsTo(requests, 'authorization/api/v1/token').length;

    sockets[0].emit('error', new Error('read ECONNRESET'));
    await settled();

    expect(requestsTo(requests, 'authorization/api/v1/token')).to.have.length(tokensBefore);
    expect(reconnectsPending(adapter)).to.equal(1);
  });

  it('falls back to the plain reconnect when the refresh fails too', async () => {
    const { adapter, sockets, routes } = createTestAdapter({ websocket: true });
    await adapter.onReady();
    /** @type {any} */ (routes)['authorization/api/v1/token'] = Object.assign(new Error('refresh rejected'), {
      response: { status: 401, data: {} },
    });

    sockets[0].emit('error', new Error('Unexpected server response: 403'));
    await settled();

    expect(sockets).to.have.length(1);
    expect(reconnectsPending(adapter)).to.equal(1);
  });

  it('ignores a socket that was already replaced', async () => {
    const { adapter, sockets } = createTestAdapter({ websocket: true });
    await adapter.onReady();

    // A token refresh reconnects without waiting for a close.
    adapter.connectWebSocket();
    expect(sockets).to.have.length(2);

    // A late close of the predecessor changes nothing.
    sockets[0].emit('close');
    expect(reconnectsPending(adapter)).to.equal(0);
  });
});

describe('the WebSocket push', () => {
  /**
   * The message listener is async and nothing awaits it, so the assertions have to
   * wait for its promise chain to settle.
   */
  function settled() {
    return new Promise((resolve) => setImmediate(resolve));
  }

  /**
   * @param {Array<{Name: string, Value: any}>} metrics
   */
  function push(metrics) {
    return JSON.stringify({ Payload: { Appliances: [{ ApplianceId: RAW_ID, Metrics: metrics }] } });
  }

  it('writes a pushed metric into the reported tree and the derived states', async () => {
    const { adapter, sockets } = createTestAdapter({ websocket: true });
    await adapter.onReady();

    sockets[0].emit(
      'message',
      push([
        { Name: 'displayTemperatureC', Value: 116 },
        { Name: 'applianceState', Value: 'RUNNING' },
      ]),
      false,
    );
    await settled();

    // Until 2026-09-02 a push landed in `events` alone and every state below
    // `status` stayed as stale as the last poll.
    const reported = await adapter.getStateAsync(SAFE_ID + '.status.properties.reported.displayTemperatureC');
    expect(reported && reported.val).to.equal(116);
    const events = await adapter.getStateAsync(SAFE_ID + '.events.displayTemperatureC');
    expect(events && events.val).to.equal(116);
    const running = await adapter.getStateAsync(SAFE_ID + '.status.running');
    expect(running && running.val).to.equal(true);
  });

  it('survives a message that is not JSON', async () => {
    const { adapter, sockets } = createTestAdapter({ websocket: true });
    await adapter.onReady();

    sockets[0].emit('message', 'not json', false);
    await settled();

    expect(/** @type {any} */ (adapter).logs.join(' ')).to.contain('Could not parse the WebSocket message');
  });
});

describe('temperature range of the selected program', () => {
  it('follows the program and falls back for one the oven does not list', async () => {
    const { adapter } = createTestAdapter();
    await adapter.onReady();
    const range = async () => {
      const object = await adapter.getObjectAsync(SAFE_ID + '.control.targetTemperatureC');
      const { min, max, step } = /** @type {any} */ (object).common;
      return [min, max, step];
    };
    const select = (program) => adapter.applyStatus(SAFE_ID, { properties: { reported: { program: program } } });

    await select('AUGRATIN');
    expect(await range()).to.deep.equal([80, 300, 5]);
    await select('DEFROST');
    expect(await range()).to.deep.equal([30, 30, 5]);
    // A push without a program keeps the range.
    await adapter.applyStatus(SAFE_ID, { properties: { reported: { displayTemperatureC: 50 } } });
    expect(await range()).to.deep.equal([30, 30, 5]);
    await select('GUIDED_UNLISTED');
    expect(await range()).to.deep.equal([30, 300, 5]);
  });

  it('applies to a program selected in ioBroker once the cloud accepted it', async () => {
    const { adapter } = createTestAdapter();
    await adapter.onReady();
    const id = adapter.namespace + '.' + SAFE_ID + '.control.';
    const max = async () => /** @type {any} */ (await adapter.getObjectAsync(id + 'targetTemperatureC')).common.max;

    await adapter.onStateChange(id + 'program', state('DEFROST', false));
    expect(await max()).to.equal(30);

    adapter.requestClient = () => Promise.reject(new Error('refused'));
    await adapter.onStateChange(id + 'program', state('AUGRATIN', false));
    expect(await max()).to.equal(30);
  });

  it('replaces the step of the previous program', async () => {
    const { adapter } = createTestAdapter({ routes: doubleOven.routes });
    await adapter.onReady();
    const id = SAFE_ID + '.control.upperOven_targetTemperatureF';
    const common = async () => /** @type {any} */ (await adapter.getObjectAsync(id)).common;

    await adapter.onStateChange(adapter.namespace + '.' + SAFE_ID + '.control.upperOven_program', state('GRILL', false));
    expect(await common()).to.include({ min: 300, max: 500, step: 25, unit: '°F' });
    await adapter.onStateChange(adapter.namespace + '.' + SAFE_ID + '.control.upperOven_program', state('KEEP', false));
    expect(await common()).to.include({ min: 170, max: 170, step: 5 });
    // The other cavity keeps its own program.
    const other = await adapter.getObjectAsync(SAFE_ID + '.control.bottomOven_targetTemperatureF');
    expect(/** @type {any} */ (other).common).to.include({ min: 170, max: 550 });
  });
});

describe('double oven', () => {
  const reported = (/** @type {string} */ upper, /** @type {string} */ bottom) => ({
    properties: {
      reported: {
        upperOven: { applianceState: upper, timeToEnd: 600 },
        bottomOven: { applianceState: bottom, timeToEnd: 0 },
      },
    },
  });

  async function start() {
    const result = createTestAdapter({ routes: doubleOven.routes });
    await result.adapter.onReady();
    return result;
  }

  it('sends the command inside its cavity and releases the button', async () => {
    const { adapter, requests } = await start();
    const button = adapter.namespace + '.' + SAFE_ID + '.remote.bottomOven_START';

    await adapter.onStateChange(button, state(true, false));

    expect(requestsTo(requests, '/command')[0].data).to.deep.equal({ bottomOven: { executeCommand: 'START' } });
    expect(await adapter.getStateAsync(button)).to.deep.equal({ val: false, ack: true });
  });

  it('warns when remote control of the addressed cavity is switched off', async () => {
    const { adapter } = await start();
    const warnings = () =>
      /** @type {any} */ (adapter).logs.filter((/** @type {string} */ line) => line.includes('Remote control of'));
    const button = adapter.namespace + '.' + SAFE_ID + '.remote.';

    await adapter.onStateChange(button + 'upperOven_START', state(true, false));
    expect(warnings()).to.deep.equal([]);
    await adapter.onStateChange(button + 'bottomOven_START', state(true, false));
    expect(warnings()).to.have.length(1);
    expect(warnings()[0]).to.contain(SAFE_ID + ' bottomOven reports "DISABLED"');
  });

  it('checks the cavity of a CustomCommand as well', async () => {
    const { adapter, requests } = await start();
    const warnings = () =>
      /** @type {any} */ (adapter).logs.filter((/** @type {string} */ line) => line.includes('Remote control of'));
    const send = (/** @type {string} */ payload) =>
      adapter.onStateChange(adapter.namespace + '.' + SAFE_ID + '.remote.CustomCommand', state(payload, false));

    for (const payload of ['{"upperOven":{"executeCommand":"START"}}', '{"bottomOven":null}', 'null', '5', '[{}]', '{"":{},"a.":{}}']) {
      await send(payload);
      expect(warnings(), payload).to.deep.equal([]);
    }
    await send('{"bottomOven":{"executeCommand":"START"}}');
    expect(warnings()).to.have.length(1);
    expect(requestsTo(requests, '/command')).to.have.length(7);
  });

  it('names the states after their cavity', async () => {
    const { adapter } = await start();
    const object = await adapter.getObjectAsync(SAFE_ID + '.status.upperOven_running');
    expect(/** @type {any} */ (object).common.name).to.equal('upperOven: A program is currently in progress');
  });

  it('derives the states of each cavity on its own', async () => {
    const { adapter } = await start();
    const value = async (/** @type {string} */ key) =>
      (await adapter.getStateAsync(SAFE_ID + '.status.' + key))?.val;
    expect(await value('upperOven_running')).to.equal(true);
    expect(await value('upperOven_finishTime')).to.be.a('number');
    expect(await value('bottomOven_running')).to.equal(false);

    await adapter.applyStatus(SAFE_ID, reported('END_OF_CYCLE', 'OFF'));
    expect(await value('upperOven_cycleFinished')).to.equal(true);
    expect(await value('bottomOven_cycleFinished')).to.equal(false);
  });
});

describe('washing machine', () => {
  const CONTROL = SAFE_ID + '.control.';
  const setup = async () => {
    const context = createTestAdapter({ routes: washer.routes });
    await context.adapter.onReady();
    const { adapter, requests } = context;
    return {
      adapter,
      write: (key, val) => adapter.onStateChange(adapter.namespace + '.' + CONTROL + key, state(val, false)),
      value: async (key) => /** @type {any} */ (await adapter.getStateAsync(CONTROL + key)).val,
      choice: async (key) => Object.keys(/** @type {any} */ (await adapter.getObjectAsync(CONTROL + key)).common.states),
      sent: () => requests.filter((request) => request.method === 'put').map((request) => request.data),
    };
  };

  it('sends a selection inside its container, with the program, and mirrors the reported one', async () => {
    const { write, value, sent } = await setup();
    expect(await value('userSelections_analogTemperature')).to.equal('60_CELSIUS');
    await write('userSelections_analogTemperature', '40_CELSIUS');
    expect(sent()).to.deep.equal([{ userSelections: { programUID: 'COTTON', analogTemperature: '40_CELSIUS' } }]);
  });

  it('sends the program just selected, not the one the appliance reported last', async () => {
    const { write, sent } = await setup();
    await write('userSelections_programUID', 'WOOL');
    await write('userSelections_analogTemperature', '30_CELSIUS');
    expect(sent()[1]).to.deep.equal({ userSelections: { programUID: 'WOOL', analogTemperature: '30_CELSIUS' } });
  });

  it('takes a stop time as a number and reads empty while none is set', async () => {
    const { adapter, write, value, sent } = await setup();
    expect(await value('stopTime')).to.equal(null);
    await write('stopTime', 7200);
    expect(sent()).to.deep.equal([{ stopTime: 7200 }]);
    const report = (stopTime) => adapter.applyStatus(SAFE_ID, { properties: { reported: { stopTime } } });
    for (const [reported, expected] of [[0, 0], [3600, 3600], ['INVALID_OR_NOT_SET_TIME', null], [-1, null]]) {
      await report(reported);
      expect(await value('stopTime'), String(reported)).to.equal(expected);
    }
  });

  it('clears a stop time with an empty value or -1 and reads empty afterwards', async () => {
    const { write, value, sent } = await setup();
    for (const cleared of [null, -1]) {
      await write('stopTime', 7200);
      await write('stopTime', cleared);
      expect(await value('stopTime'), String(cleared)).to.equal(null);
    }
    expect(sent()).to.deep.equal([{ stopTime: 7200 }, { stopTime: -1 }, { stopTime: 7200 }, { stopTime: -1 }]);
  });

  it('removes writable states of an older version that send nothing any more', async () => {
    const command = { access: 'write', type: 'string', values: { UNINSTALL: {} } };
    const { adapter } = createTestAdapter({
      routes: {
        ...washer.routes,
        capabilities: {
          ...washer.routes.capabilities,
          'networkInterface/startUpCommand': command,
          executeCommand: { access: 'write', type: 'string', values: { START: {}, PAUSE: { disabled: true } } },
        },
      },
    });
    const old = /** @type {any} */ ({ type: 'state', common: { type: 'boolean' }, native: {} });
    const gone = [CONTROL + 'networkInterface_startUpCommand', SAFE_ID + '.remote.PAUSE'];
    for (const id of gone) {
      await adapter.extendObject(id, old);
    }
    await adapter.onReady();
    for (const id of gone) {
      expect(await adapter.getObjectAsync(id), id).to.equal(null);
    }
    for (const id of [CONTROL + 'stopTime', SAFE_ID + '.remote.START', SAFE_ID + '.remote.CustomCommand']) {
      expect(await adapter.getObjectAsync(id), id).to.not.equal(null);
    }
  });

  it('offers only what the selected program takes', async () => {
    const { adapter, write, choice } = await setup();
    const select = (programUID) => adapter.applyStatus(SAFE_ID, { properties: { reported: { userSelections: { programUID } } } });
    expect(await choice('userSelections_programUID')).to.deep.equal(['COTTON', 'ECO', 'WOOL']);

    await select('ECO');
    expect(await choice('userSelections_analogTemperature')).to.deep.equal(['40_CELSIUS']);
    await write('userSelections_programUID', 'WOOL');
    expect(await choice('userSelections_analogTemperature')).to.deep.equal(['30_CELSIUS', '40_CELSIUS']);
    expect(await choice('userSelections_analogSpinSpeed')).to.deep.equal(['800_RPM']);
    await select('UNLISTED');
    expect(await choice('userSelections_analogTemperature')).to.deep.equal(['30_CELSIUS', '40_CELSIUS', '60_CELSIUS']);
  });

  it('removes the choice an older version left on the object and keeps the settings of the user', async () => {
    const { adapter } = createTestAdapter({ routes: washer.routes });
    const custom = { 'history.0': { enabled: true } };
    const old = { type: 'string', states: { '-1': '-1' }, custom };
    await adapter.extendObject(CONTROL + 'stopTime', /** @type {any} */ ({ type: 'state', common: old, native: {} }));
    await adapter.onReady();
    const { common } = /** @type {any} */ (await adapter.getObjectAsync(CONTROL + 'stopTime'));
    expect(common).to.include({ type: 'number', min: 0, max: 86400 });
    expect(common).to.not.have.property('states');
    expect(common.custom).to.deep.equal(custom);
  });
});

describe('the look after the end of a program', () => {
  const setup = async () => {
    const { adapter, requests } = createTestAdapter({ routes: washer.routes });
    await adapter.onReady();
    const timers = () => /** @type {any} */ (adapter).timers;
    const before = new Set(timers());
    return {
      adapter,
      requests,
      report: (reported) => adapter.applyStatus(SAFE_ID, { properties: { reported } }),
      looks: () => timers().filter((timer) => !before.has(timer)),
    };
  };

  it('asks the cloud once, 70 seconds after the expected end', async () => {
    const { requests, report, looks } = await setup();
    await report({ applianceState: 'RUNNING', timeToEnd: 600 });
    await report({ applianceState: 'RUNNING', timeToEnd: 590 });
    expect(looks()).to.have.length(1);
    expect(looks()[0].ms).to.be.within(669000, 670000);

    // The last minute reports no remaining time, which is no reason to drop the look.
    await report({ applianceState: 'RUNNING', timeToEnd: 0 });
    expect(looks()).to.have.length(1);
    const polls = requests.length;
    looks()[0].handler();
    expect(requests).to.have.length(polls + 1);
  });

  it('does not repeat while the remaining time stands still, and looks again once it moves', async () => {
    const { adapter, report, looks } = await setup();
    const realNow = Date.now;
    let now = realNow();
    Date.now = () => now;
    const poll = async () => {
      const [look] = looks();
      now += look.ms;
      /** @type {any} */ (adapter).clearTimeout(look);
      look.handler();
      await /** @type {any} */ (adapter).runningUpdate;
    };
    try {
      // The poll itself answers nothing about the program, the reports below stand for it.
      /** @type {any} */ (adapter).pollDevices = async () => {};
      await report({ applianceState: 'RUNNING', timeToEnd: 100 });
      await report({ applianceState: 'RUNNING', timeToEnd: 60 });
      await poll();
      for (let round = 0; round < 3; round++) {
        await report({ applianceState: 'RUNNING', timeToEnd: 60 });
        expect(looks(), 'round ' + round).to.have.length(0);
        now += 10 * 60 * 1000;
      }
      await report({ applianceState: 'RUNNING', timeToEnd: 1200 });
      expect(looks()).to.have.length(1);
      // The next program gets a look of its own, even with the same remaining time.
      await poll();
      await report({ applianceState: 'IDLE', timeToEnd: 0 });
      await report({ applianceState: 'RUNNING', timeToEnd: 1200 });
      expect(looks()).to.have.length(1);
    } finally {
      Date.now = realNow;
    }
  });

  it('shares a poll that is still in flight and polls again after it', async () => {
    const { adapter, requests } = await setup();
    const before = requests.length;
    await Promise.all([adapter.updateDevices(), adapter.updateDevices()]);
    expect(requests).to.have.length(before + 1);
    await adapter.updateDevices();
    expect(requests).to.have.length(before + 2);
  });

  it('follows a changed end and is dropped when the program stops or pauses', async () => {
    const { report, looks } = await setup();
    for (const applianceState of ['IDLE', 'PAUSED', 'END_OF_CYCLE']) {
      await report({ applianceState: 'RUNNING', timeToEnd: 600 });
      await report({ applianceState: 'RUNNING', timeToEnd: 3600 });
      expect(looks()).to.have.length(1);
      expect(looks()[0].ms).to.be.above(3600000);
      await report({ applianceState, timeToEnd: 3600 });
      expect(looks(), applianceState).to.have.length(0);
    }
  });

  it('does not arm a timer for an end no timer can hold, nor after unload', async () => {
    const { adapter, report, looks } = await setup();
    await report({ applianceState: 'RUNNING', timeToEnd: 1e9 });
    expect(looks()).to.have.length(0);
    await report({ applianceState: 'RUNNING', timeToEnd: 600 });
    await adapter.onUnload(() => {});
    expect(looks()).to.have.length(0);
    await report({ applianceState: 'RUNNING', timeToEnd: 6000 });
    expect(looks()).to.have.length(0);
  });
});

describe('the WebSocket heartbeat', () => {
  const setup = async () => {
    const { adapter, sockets } = createTestAdapter({ websocket: true });
    await adapter.onReady();
    sockets[0].emit('open');
    return { adapter, sockets, intervals: () => /** @type {any} */ (adapter).intervals };
  };

  it('pings within the idle limit of the cloud and keeps a connection that answers', async () => {
    const { sockets, intervals } = await setup();
    expect(intervals()).to.have.length(1);
    expect(intervals()[0].ms).to.be.below(600 * 1000);
    for (let i = 1; i <= 3; i++) {
      intervals()[0].handler();
      expect(sockets[0].pings).to.equal(i);
      sockets[0].emit('pong');
    }
    expect(sockets[0].closed).to.equal(false);
  });

  it('replaces a connection that does not answer', async () => {
    const { adapter, sockets, intervals } = await setup();
    const { handler } = intervals()[0];
    handler();
    handler();
    expect(sockets[0].closed).to.equal(true);
    expect(intervals()).to.have.length(0);
    expect(/** @type {any} */ (adapter).timers.filter((/** @type {any} */ timer) => timer.ms === 5000)).to.have.length(1);
  });

  it('runs for the current connection only and ends with the adapter', async () => {
    const { adapter, sockets, intervals } = await setup();
    adapter.connectWebSocket();
    expect(intervals()).to.have.length(0);
    sockets[1].emit('open');
    sockets[0].emit('open');
    expect(intervals()).to.have.length(1);
    await adapter.onUnload(() => {});
    expect(intervals()).to.have.length(0);
  });
});
