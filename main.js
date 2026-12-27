'use strict';

/*
 * Created with @iobroker/create-adapter v2.5.0
 */

const utils = require('@iobroker/adapter-core');
const axios = require('axios').default;
const Json2iob = require('json2iob');
const WebSocket = require('ws');

const alertLabels = require('./lib/alertLabels.json');
const { LOGIN_FAILURE_HINTS, classifyLoginAnswer, isTransientFetchError } = require('./lib/apiErrors');
const { ALERT_STATES, summarizeAlerts } = require('./lib/alerts');
const {
  PROGRAM_SELECTORS,
  buildCapabilityStates,
  buildCommandPayload,
  clearsTime,
  collapseValueLists,
  obsoleteControlIds,
} = require('./lib/capabilities');
const {
  BRANDS,
  apiHeaders,
  createSignature,
  gigyaLoginRequest,
  normalizeSession,
  tokenRequest,
} = require('./lib/cloudApi');
const { DERIVED_STATES, OVEN_CAVITIES, deriveStatus, metricsToReported } = require('./lib/derived');
const {
  emptyShadowKeys,
  migrateDevice,
  removeCollapsedValueChannels,
  removeObsoleteTree,
} = require('./lib/migrations');
const { FORBIDDEN_CHARS, sanitizeJsonKeys, sanitizeObjectId, stringifyRedactedData } = require('./lib/objectIds');
const { healthFindings } = require('./lib/health');
const { DEFAULT_URLS } = require('./lib/regionUrls');
const {
  BASE_REMOTE_COMMANDS,
  buildRemoteStates,
  collectExecuteCommands,
  obsoleteRemoteIds,
} = require('./lib/remoteCommands');
const { loadSession, saveSession, clearSession } = require('./lib/sessionStore');
const { collectStateMeta, collectShadowTimestamps } = require('./lib/stateMeta');

const REQUEST_TIMEOUT_MS = 30 * 1000;
// The admin UI offers the same bounds, so a value outside them was edited by hand.
const MIN_UPDATE_INTERVAL_MINUTES = 1;
const MAX_UPDATE_INTERVAL_MINUTES = 24 * 60;
const DEFAULT_UPDATE_INTERVAL_MINUTES = 10;
const LOGOUT_TIMEOUT_MS = 2 * 1000;
// A 403 that survives a fresh token is not a token problem, so re-authenticating on
// every reconnect would only hammer the auth endpoint every five seconds.
const WS_AUTH_REFRESH_MIN_GAP_MS = 60 * 1000;
// Half of the 600 s after which the cloud drops an idle connection. Whether it counts a
// ping as activity is not verified; if it does not, the reconnect takes over as before.
const WS_PING_INTERVAL_MS = 5 * 60 * 1000;
// More than the minute `finishTime` may be off, so the program is over by then.
const END_POLL_DELAY_MS = 70 * 1000;
const MAX_TIMEOUT_MS = 2 ** 31 - 1;

/**
 * Object id of a reported value below `<device>.status.properties.reported`.
 *
 * @param {string} id - sanitized ioBroker device id
 * @param {string[]} path - keys below `reported`, as the cloud sends them
 * @returns {string}
 */
function reportedId(id, path) {
  return id + '.status.properties.reported.' + path.map(part => sanitizeObjectId(part)).join('.');
}

class ElectroluxAeg extends utils.Adapter {
  /**
   * @param {Partial<utils.AdapterOptions>} [options={}]
   */
  constructor(options) {
    super({
      ...options,
      name: 'electrolux-aeg',
    });
    this.on('ready', this.onReady.bind(this));
    // js-controller does not await the listener, so a rejected state change would
    // surface as an unhandled rejection and take the whole instance down.
    this.on('stateChange', (id, state) => {
      this.onStateChange(id, state).catch(error => {
        this.log.error('Could not handle the change of ' + id + ': ' + ((error && error.message) || String(error)));
      });
    });
    this.on('unload', this.onUnload.bind(this));
    this.on('message', obj => {
      this.onMessage(obj).catch(error => {
        this.log.error(
          'Could not answer the message ' + (obj && obj.command) + ': ' + ((error && error.message) || String(error)),
        );
      });
    });
    this.deviceArray = []; // Raw appliance IDs for API calls.
    this.deviceIdMap = {}; // Sanitized ioBroker ID -> raw appliance ID.
    this.commandIdMap = {}; // Full remote state ID -> {command, container} with the raw API names.
    this.derivedState = {}; // Prefix of the derived states -> last derived status, for edge detection.
    this.capabilityIdMap = {}; // Full control state ID -> {container, key, kind, constValue, unsetValue, min}.
    this.controlStates = {}; // Sanitized ioBroker ID -> readable control states of that device.
    this.appliedLimits = new Map(); // Control state ID -> limits of the program its object carries.
    /** @type {Promise<void> | null} */
    this.runningUpdate = null; // Poll in flight, shared by everything that asks for one.
    /** @type {Map<string, {finishTime: number, remaining: number|null, done: boolean, timer: ioBroker.Timeout | undefined}>} */
    this.endPolls = new Map(); // Prefix of the derived states -> look planned for the end of its program.
    this.stateMetaDone = new Set(); // Object ids that already received role and unit.
    // What the page "Health" of admin is told, see lib/health.js.
    /** @type {import('./lib/health').ConfigProblem | null} */
    this.configProblem = null;
    /** @type {import('./lib/health').LoginProblem | null} */
    this.loginProblem = null;
    this.applianceNames = {}; // Sanitized ioBroker ID -> name from the appliance list.
    this.connectionStates = {}; // Sanitized ioBroker ID -> last reported connectionState.
    this.urls = { ...DEFAULT_URLS }; // European endpoints, see lib/regionUrls.js.
    this.FORBIDDEN_CHARS = FORBIDDEN_CHARS; // Read by json2iob.
    this.json2iob = new Json2iob(this);
    this.requestClient = axios.create({ timeout: REQUEST_TIMEOUT_MS });
    /** @type {ioBroker.Timeout | null | undefined} */
    this.updateInterval = null;
    /** @type {ioBroker.Timeout | null | undefined} */
    this.refreshTokenTimeout = null;
    /** @type {ioBroker.Timeout | null | undefined} */
    this.refreshTimeout = null;
    /** @type {ioBroker.Timeout | null | undefined} */
    this.reconnectWebSocketTimeout = null;
    /** @type {ioBroker.Interval | null | undefined} */
    this.webSocketPingInterval = null;
    this.unloading = false;
    this.loginTestRunning = false; // A login test from the settings page is in flight.
    this.lastWebSocketAuthRefresh = 0; // Throttle for the token refresh a 403 on the socket triggers.
    this.session = {};
    this.ws = null;
  }

  /**
   * Is called when databases are connected and adapter received configuration.
   */
  async onReady() {
    // Reset the connection indicator during startup
    this.setStateChanged('info.connection', false, true);
    if (!this.checkConfig()) {
      return;
    }

    // onStateChange only ever acts on a control state or a remote button. Watching
    // the whole namespace also woke it for every value the poll writes.
    this.subscribeStates('*.control.*');
    this.subscribeStates('*.remote.*');

    await this.restoreSession();
    if (!this.session.accessToken) {
      await this.login();
    }

    if (this.session.accessToken) {
      // A restored or refreshed session skips login(), the only other place that
      // flips the indicator.
      this.setStateChanged('info.connection', true, true);
      await this.getDeviceList();
      await this.updateDevices();
      this.scheduleUpdateDevices();
      this.connectWebSocket();
      this.scheduleRefreshToken();
    }
  }

  /**
   * Clamp the update interval and refuse a configuration the adapter cannot run with.
   *
   * @returns {boolean} false when the adapter must not start
   */
  checkConfig() {
    // Number() rather than a comparison: `NaN < 1` and `NaN > 1440` are both false,
    // so an interval that is not a number would pass both bounds and end up in
    // setTimeout(NaN), which fires at once and reschedules itself for ever.
    const interval = Number(this.config.interval);
    if (!Number.isFinite(interval)) {
      this.log.info('The update interval is not a number, using ' + DEFAULT_UPDATE_INTERVAL_MINUTES);
      this.config.interval = DEFAULT_UPDATE_INTERVAL_MINUTES;
    } else if (interval < MIN_UPDATE_INTERVAL_MINUTES) {
      this.log.info('Set interval to minimum ' + MIN_UPDATE_INTERVAL_MINUTES);
      this.config.interval = MIN_UPDATE_INTERVAL_MINUTES;
    } else if (interval > MAX_UPDATE_INTERVAL_MINUTES) {
      this.log.info('Set interval to maximum ' + MAX_UPDATE_INTERVAL_MINUTES);
      this.config.interval = MAX_UPDATE_INTERVAL_MINUTES;
    } else {
      this.config.interval = interval;
    }
    if (!Object.hasOwn(BRANDS, this.config.type)) {
      // Every request reads its keys from this table, so an unknown brand would throw
      // on the first call instead of saying what is wrong.
      this.log.error(
        'Unknown appliance brand "' + this.config.type + '", expected one of: ' + Object.keys(BRANDS).join(', '),
      );
      this.configProblem = 'brand';
      return false;
    }
    if (!this.config.username || !this.config.password) {
      this.log.error('Please set username and password in the instance settings');
      this.configProblem = 'credentials';
      return false;
    }
    return true;
  }

  scheduleUpdateDevices() {
    if (this.unloading) {
      return;
    }
    if (this.updateInterval) {
      this.clearTimeout(this.updateInterval);
    }
    this.updateInterval = this.setTimeout(
      async () => {
        try {
          if (!this.deviceArray.length) {
            // The list is fetched once at start. If that answer could not be read there
            // is nothing to poll, and without this the adapter stays empty until it is
            // restarted by hand.
            await this.getDeviceList();
          }
          await this.updateDevices();
        } finally {
          this.scheduleUpdateDevices();
        }
      },
      this.config.interval * 60 * 1000,
    );
  }

  scheduleRefreshToken() {
    if (this.refreshTokenTimeout) {
      this.clearTimeout(this.refreshTokenTimeout);
    }
    // Refresh five minutes before the access token expires; fall back to 30 minutes
    // if the server did not advertise an expires_in.
    const fallbackTimeout = 30 * 60 * 1000;
    const expiresIn = Number(this.session.expiresIn);
    const expireTimeout =
      Number.isFinite(expiresIn) && expiresIn > 0
        ? Math.max(60 * 1000, expiresIn * 1000 - 5 * 60 * 1000)
        : fallbackTimeout;
    this.refreshTokenTimeout = this.setTimeout(async () => {
      await this.refreshToken();
    }, expireTimeout);
  }

  /**
   * Headers of an OCP API request with the current access token.
   *
   * @param {Record<string, string>} [extra] - added or overriding headers
   * @returns {Record<string, string>}
   */
  apiHeaders(extra) {
    return apiHeaders(this.config.type, this.session.accessToken, extra);
  }

  parseJson(path, data, options) {
    return this.json2iob.parse(sanitizeObjectId(path), sanitizeJsonKeys(data), options);
  }

  logDebugData(data) {
    this.log.debug(stringifyRedactedData(data));
  }

  /**
   * Report a failed request without handing the request itself to the log.
   *
   * An axios error carries the whole request in `config`: the Authorization header
   * on every call, and on `accounts.login` the password in the body. Logging the
   * error object writes both into the ioBroker log, which the user shares in issues.
   * Only the message, the status and the redacted response body go in.
   *
   * @param {string} context - what was being attempted
   * @param {any} error - axios error or anything else that was thrown
   */
  logRequestError(context, error) {
    const status = error && error.response ? error.response.status : (error && error.code) || '';
    this.log.error(context + ': ' + ((error && error.message) || String(error)) + (status ? ' (' + status + ')' : ''));
    if (error && error.response && error.response.data !== undefined) {
      this.log.error(stringifyRedactedData(error.response.data));
    }
  }

  /**
   * Report a response that arrived but does not carry what the next step reads.
   *
   * The cloud answers some failures with a 200 and a body of its own shape, so a
   * request that was not rejected still has to be looked at before its fields are
   * used. Without this the adapter dies on a TypeError deep in the call and the log
   * shows a stack instead of what went wrong.
   *
   * @param {string} context - what was being attempted
   * @param {any} data - the response body
   */
  reportUnusableResponse(context, data) {
    this.log.error(context + '. The cloud answered with: ' + stringifyRedactedData(data));
  }

  /**
   * @param {string} id - sanitized ioBroker device id
   * @param {any} data - appliance payload
   */
  async updateActiveAlerts(id, data) {
    for (const [key, common] of Object.entries(ALERT_STATES)) {
      await this.extendObject(id + '.status.' + key, { type: 'state', common: { ...common }, native: {} });
    }
    for (const [key, value] of Object.entries(summarizeAlerts(data, alertLabels))) {
      await this.setStateChangedAsync(id + '.status.' + key, value, true);
    }
  }

  /**
   * Create a writable state for every writable capability of an appliance.
   *
   * The states live in a separate `control` channel, so the existing `remote`
   * channel with its buttons and the CustomCommand escape hatch stays untouched.
   *
   * @param {string} id - sanitized ioBroker device id
   * @param {any} capabilities - `/capabilities` response
   */
  async createControlStates(id, capabilities) {
    const { states, skipped, collisions } = buildCapabilityStates(capabilities, id + '.control');
    await this.removeObsoleteStates(obsoleteControlIds(capabilities, id + '.control', states));
    if (!states.length) {
      return;
    }
    await this.extendObject(id + '.control', {
      type: 'channel',
      common: {
        name: 'Writable appliance settings',
      },
      native: {},
    });
    for (const collision of collisions) {
      this.log.warn(
        'Capability "' +
          collision.name +
          '" maps to the same object id as "' +
          collision.existing +
          '" (' +
          collision.objectId +
          ') and was skipped',
      );
    }
    for (const name of skipped) {
      this.log.debug('Capability "' + name + '" is nested deeper than expected and was skipped');
    }
    for (const state of states) {
      this.capabilityIdMap[this.namespace + '.' + state.objectId] = {
        container: state.container,
        key: state.key,
        kind: state.kind,
        constValue: state.constValue,
        unsetValue: state.unsetValue,
        min: state.object.common.min,
      };
      await this.writeControlObject(state.objectId, state.object.common);
      if (state.limits) {
        this.appliedLimits.set(state.objectId, state.limits.default);
      }
    }
    // Keep the readable control states around, so their value can be mirrored from
    // the reported state - otherwise they would go stale as soon as somebody
    // changes a setting on the appliance itself.
    this.controlStates[id] = states.filter(state => state.kind !== 'const');
    // A capability the appliance does not report - `targetFoodProbeTemperatureC`
    // while no probe is plugged in - is never touched by syncControlStates, and a
    // state that was never written has neither an ack nor a timestamp. Write the
    // unknown value once, so it reads as "not set yet" instead of as a state the
    // adapter forgot about.
    for (const state of this.controlStates[id]) {
      if (!(await this.getStateAsync(state.objectId))) {
        await this.setStateAsync(state.objectId, null, true);
      }
    }
    this.log.debug('Created ' + states.length + ' control states for ' + id);
  }

  /**
   * Delete writable states of an older version that no longer send anything.
   *
   * @param {string[]} objectIds
   */
  async removeObsoleteStates(objectIds) {
    for (const objectId of objectIds) {
      await removeObsoleteTree(
        this,
        objectId,
        'Removed "' + objectId + '": the adapter does not offer this setting or command any more.',
      );
    }
  }

  /**
   * Write the object of a control state.
   *
   * `extendObject` may merge `common.states` into the values already there, so a value no
   * longer on offer would stay in the list. What the user added to the object is kept.
   *
   * @param {string} objectId
   * @param {Record<string, any>} common - without `states` the object has none afterwards
   */
  async writeControlObject(objectId, common) {
    const existing = /** @type {any} */ (await this.getObjectAsync(objectId));
    const merged = { ...(existing && existing.common), ...common };
    if (!common.states) {
      delete merged.states;
    }
    await this.setObjectAsync(objectId, { native: {}, ...existing, type: 'state', common: merged });
  }

  /**
   * Create the buttons of the `remote` channel: Refresh, CustomCommand and every
   * `executeCommand` value the appliance offers.
   *
   * @param {string} id - sanitized ioBroker device id
   * @param {any} capabilities - `/capabilities` response
   */
  async createRemoteStates(id, capabilities) {
    // Not every appliance exposes executeCommand; the control states must still be
    // created for those.
    const remoteArray = [...BASE_REMOTE_COMMANDS, ...collectExecuteCommands(capabilities)];
    const { states, collisions } = buildRemoteStates(remoteArray, id + '.remote');
    await this.removeObsoleteStates(obsoleteRemoteIds(capabilities, id + '.remote', states));
    for (const collision of collisions) {
      this.log.warn(
        'Remote command "' +
          collision.name +
          '" maps to the same object id as "' +
          collision.existing +
          '" (' +
          collision.objectId +
          ') and was skipped',
      );
    }
    for (const state of states) {
      this.commandIdMap[this.namespace + '.' + state.objectId] = {
        command: state.command,
        container: state.container,
      };
      await this.extendObject(state.objectId, state.object);
    }
  }

  /**
   * Put a button back after it was pressed.
   *
   * Without this the state stays at `true` and unacknowledged for good: the admin
   * tree shows a button that looks permanently pressed and a command that was never
   * confirmed. It is released whether or not the cloud accepted the command - a
   * button is the press, not the result, and a failure is in the log.
   *
   * @param {string} id - full id of the button state
   */
  async releaseButton(id) {
    await this.setStateAsync(id, false, true);
  }

  /**
   * Warn when the appliance is known to have remote control switched off.
   *
   * Most appliances only accept commands after remote control was armed on the
   * device itself. Without this the command is simply swallowed by the cloud and
   * the log shows nothing. Only clearly negative values are reported, so an
   * unknown vocabulary does not produce false warnings - the value is logged
   * with it.
   *
   * @param {string} safeDeviceId - sanitized ioBroker device id
   * @param {string[]} containers - raw names of the containers the command goes to, e.g. a cavity
   */
  async warnIfRemoteControlDisabled(safeDeviceId, containers) {
    const paths = [['remoteControl'], ...containers.map(container => [container, 'remoteControl'])];
    for (const path of paths) {
      const state = await this.getStateAsync(reportedId(safeDeviceId, path));
      if (!state || state.val === undefined || state.val === null) {
        continue;
      }
      const value = state.val;
      const disabled =
        value === false ||
        ['DISABLED', 'OFF', 'NOT_ENABLED', 'FALSE', 'TEMPORARY_LOCKED'].includes(String(value).toUpperCase());
      if (disabled) {
        this.log.warn(
          'Remote control of ' +
            [safeDeviceId, ...path.slice(0, -1)].join(' ') +
            ' reports "' +
            value +
            '". The appliance will most likely ignore this command until remote start is armed on the device itself.',
        );
        return;
      }
    }
  }

  /**
   * Send a command payload to an appliance.
   *
   * @param {string} deviceId - raw appliance id
   * @param {any} data - command payload
   * @returns {Promise<boolean>} true when the cloud accepted the command
   */
  async sendCommand(deviceId, data) {
    return await this.requestClient({
      method: 'put',
      maxBodyLength: Infinity,
      url: this.urls.api + '/appliance/api/v2/appliances/' + deviceId + '/command?brand=' + this.config.type,
      headers: this.apiHeaders({ 'User-Agent': 'Electrolux/3.2 android/9', 'Content-Type': 'application/json' }),
      data: data,
    })
      .then(res => {
        this.logDebugData(res.data);
        return true;
      })
      .catch(error => {
        this.logRequestError('Could not send the command', error);
        return false;
      });
  }

  /**
   * Single write path for appliance status data. Polling and the WebSocket both
   * go through here, so both produce the same object tree.
   *
   * @param {string} id - sanitized ioBroker device id
   * @param {any} data - appliance payload
   */
  async applyStatus(id, data) {
    // Only appliances of the list: a push for any other id must not grow the map.
    if (data && data.connectionState !== undefined && Object.hasOwn(this.applianceNames, id)) {
      this.connectionStates[id] = data.connectionState;
    }
    if (data && data.properties) {
      // See migrateDevice(): the timestamps freeze, the pending half stays empty.
      delete data.properties.metadata;
      for (const key of emptyShadowKeys(data.properties)) {
        delete data.properties[key];
      }
    }
    await this.parseJson(id + '.status', data, { channelName: 'Interval Status' });
    // WebSocket messages can be partial updates. Only touch the alert states when
    // the payload actually carries an `alerts` key, otherwise a delta without
    // alerts would clear the active alert summary.
    if (data && data.properties && data.properties.reported && data.properties.reported.alerts !== undefined) {
      await this.updateActiveAlerts(id, data);
    }
    await this.applyStateMeta(id, data);
    await this.updateDerivedStates(id, data);
    await this.syncControlStates(id, data);
  }

  /**
   * Stamp the reported states with the moment the appliance changed them, not with
   * the moment this start happened to poll them.
   *
   * Only the device list carries a filled shadow `metadata`, so this runs once per
   * start - which is exactly when it pays off. After a restart the poll would give
   * every value the start time, and a change that happened during the downtime would
   * land in the history at the wrong moment.
   *
   * Written before json2iob sees the payload: js-controller derives `lc` from `ts`
   * when the value changes, so this write is the change, and the parser's own write
   * a moment later finds the same value and leaves `lc` alone. A state that does not
   * exist yet is skipped - a first start has no history worth preserving, and writing
   * one would only warn about the missing object.
   *
   * @param {string} id - sanitized ioBroker device id
   * @param {any} data - appliance payload, before applyStatus drops the metadata
   */
  async stampReportedTimestamps(id, data) {
    // A shadow timestamp from the future means the appliance clock runs ahead of
    // ours; stamping with it would park the value at the end of every history query.
    const limit = Date.now() + 60 * 1000;
    for (const entry of collectShadowTimestamps(data)) {
      if (entry.ts > limit) {
        this.log.debug('Ignored a shadow timestamp ahead of our clock: ' + entry.path.join('.') + ' ' + entry.ts);
        continue;
      }
      const objectId = reportedId(id, entry.path);
      if (!(await this.getStateAsync(objectId))) {
        continue;
      }
      await this.setStateAsync(objectId, { val: entry.value, ack: true, ts: entry.ts });
    }
  }

  /**
   * Add role and unit to the reported states that the adapter knows about.
   *
   * `json2iob` only knows the data type, so without this every value stays a
   * plain `value` state without a unit and the ioBroker type detector, VIS and
   * the history adapters cannot make sense of it. Runs once per state per
   * adapter start, the object does not change afterwards.
   *
   * @param {string} id - sanitized ioBroker device id
   * @param {any} data - appliance payload
   */
  async applyStateMeta(id, data) {
    for (const meta of collectStateMeta(data)) {
      const objectId = reportedId(id, meta.path);
      if (this.stateMetaDone.has(objectId)) {
        continue;
      }
      this.stateMetaDone.add(objectId);
      const object = await this.getObjectAsync(objectId);
      if (!object || object.type !== 'state') {
        continue;
      }
      // A model may report a known capability in another shape. Leave those alone
      // instead of labelling a string as a temperature.
      if (object.common.type !== meta.type) {
        this.log.debug(
          'Skipped metadata for ' + objectId + ': expected type ' + meta.type + ', found ' + object.common.type,
        );
        continue;
      }
      await this.extendObject(objectId, { common: meta.common });
    }
  }

  /**
   * Mirror the reported values into the writable control states, so they show what
   * the appliance actually uses and not only what was written last.
   *
   * @param {string} id - sanitized ioBroker device id
   * @param {any} data - appliance payload
   */
  async syncControlStates(id, data) {
    const states = this.controlStates[id];
    const reported = data && data.properties && data.properties.reported;
    if (!states || !reported) {
      return;
    }
    for (const state of states) {
      const source = state.container ? reported[state.container] : reported;
      if (!source || typeof source !== 'object') {
        continue;
      }
      const program = state.limits && source[state.limits.selector];
      if (typeof program === 'string') {
        // Before the value: js-controller compares a written value with min and max.
        await this.applyProgramLimits(state.objectId, state.limits, program);
      }
      const value = source[state.key];
      if (value === undefined || value === null) {
        continue;
      }
      // An ON/OFF capability is reported either as the literal `ON`/`OFF` or, as the
      // oven does for `cavityLight`, as a real boolean. Only the string needs mapping.
      let mirrored =
        state.kind === 'onoff' && typeof value !== 'boolean' ? String(value).toUpperCase() === 'ON' : value;
      if (state.unsetValue !== undefined && !(Number.isFinite(value) && value >= state.object.common.min)) {
        // A time that is not set is reported as -1 or as a word, outside of the range.
        mirrored = null;
      }
      await this.setStateChangedAsync(state.objectId, mirrored, true);
    }
  }

  /**
   * Give a control state the limits of the selected program. A program without limits of
   * its own, or one the capabilities do not list, gets the default ones.
   *
   * @param {string} objectId - id of the control state
   * @param {import('./lib/capabilities').ProgramLimits} limits
   * @param {string} program - reported program
   */
  async applyProgramLimits(objectId, limits, program) {
    const limit = limits.programs.get(program) || limits.default;
    if (this.appliedLimits.get(objectId) === limit) {
      return;
    }
    await this.writeControlObject(objectId, limit);
    this.appliedLimits.set(objectId, limit);
  }

  /**
   * Apply the limits of a program that was just selected in ioBroker, so a temperature
   * written right after it does not meet the limits of the previous one.
   *
   * @param {string} id - sanitized ioBroker device id
   * @param {string|null} container - container the program capability sits in
   * @param {string} program - selected program
   */
  async applySelectedProgram(id, container, program) {
    for (const state of this.controlStates[id] || []) {
      if (state.limits && state.container === container) {
        await this.applyProgramLimits(state.objectId, state.limits, program);
      }
    }
  }

  /**
   * Update the convenience states of the appliance and, on a double oven, of each cavity.
   *
   * @param {string} id - sanitized ioBroker device id
   * @param {any} data - appliance payload
   */
  async updateDerivedStates(id, data) {
    const reported = data && data.properties && data.properties.reported;
    if (!reported) {
      return;
    }
    await this.writeDerivedStates(id, null, reported);
    for (const cavity of OVEN_CAVITIES) {
      await this.writeDerivedStates(id, cavity, reported[cavity]);
    }
  }

  /**
   * Create and update the convenience states (`running`, `finishTime`,
   * `cycleFinished`) derived from the raw payload.
   *
   * The remaining time is not among them: `properties.reported.timeToEnd` already
   * carries it in seconds, with role and unit set by `applyStateMeta`.
   *
   * @param {string} id - sanitized ioBroker device id
   * @param {string|null} cavity - cavity the values belong to, null for the appliance itself
   * @param {any} reported - reported values of the appliance or of the cavity
   */
  async writeDerivedStates(id, cavity, reported) {
    if (!reported) {
      return;
    }
    const prefix = id + '.status.' + (cavity ? cavity + '_' : '');
    if (!this.derivedState[prefix]) {
      // Restore the previous cycle state after an adapter restart, otherwise the
      // first payload after a restart would look like a fresh program end.
      const running = await this.getStateAsync(prefix + 'running');
      const finishTime = await this.getStateAsync(prefix + 'finishTime');
      this.derivedState[prefix] = {
        running: !!(running && running.val),
        finishTime: finishTime && typeof finishTime.val === 'number' ? finishTime.val : null,
      };
    }

    const derived = deriveStatus(reported, this.derivedState[prefix]);
    if (!derived) {
      return;
    }

    for (const [key, common] of Object.entries(DERIVED_STATES)) {
      const name = cavity ? cavity + ': ' + common.name : common.name;
      await this.extendObject(prefix + key, { type: 'state', common: { ...common, name }, native: {} });
    }
    for (const key of Object.keys(DERIVED_STATES)) {
      await this.setStateChangedAsync(prefix + key, derived[key], true);
    }

    this.derivedState[prefix] = derived;
    this.planEndPoll(prefix, derived);
  }

  /**
   * Plan one poll for shortly after a program is expected to end. The cloud does not
   * reliably push the end, and the next regular poll can be a whole interval away.
   *
   * A program that is still running after that poll gets another one only when its
   * remaining time has changed: an appliance that went offline reports the same one for ever.
   *
   * @param {string} prefix - prefix of the derived states the program belongs to
   * @param {{applianceState: string, running: boolean, remaining: number|null, finishTime: number|null}} derived
   */
  planEndPoll(prefix, derived) {
    const planned = this.endPolls.get(prefix);
    const runsDown = derived.running && derived.applianceState !== 'PAUSED';
    // Without a remaining time the program is at its very end: keep what is planned.
    if (runsDown && derived.finishTime === null) {
      return;
    }
    if (runsDown && planned) {
      const sameRemaining = derived.remaining === null || derived.remaining === planned.remaining;
      if (planned.done ? sameRemaining : planned.finishTime === derived.finishTime) {
        planned.remaining = derived.remaining === null ? planned.remaining : derived.remaining;
        return;
      }
    }
    if (planned) {
      this.clearTimeout(planned.timer);
      this.endPolls.delete(prefix);
    }
    if (!runsDown || derived.finishTime === null || this.unloading) {
      return;
    }
    const delay = Math.max(0, derived.finishTime - Date.now()) + END_POLL_DELAY_MS;
    if (delay > MAX_TIMEOUT_MS) {
      return;
    }
    const { finishTime, remaining } = derived;
    const timer = this.setTimeout(() => {
      const entry = this.endPolls.get(prefix);
      if (entry) {
        entry.done = true;
      }
      void this.updateDevices();
    }, delay);
    this.endPolls.set(prefix, { finishTime, remaining, done: false, timer });
  }

  /**
   * Directory for adapter owned files of this instance.
   *
   * @returns {string}
   */
  dataDir() {
    return utils.getAbsoluteInstanceDataDir(this);
  }

  /**
   * Persist the refresh token, so a restart does not need a new Gigya login.
   * Repeated logins are what runs an account into the cloud's rate limit.
   *
   * @returns {boolean} true when the token was stored
   */
  storeSession() {
    const stored = saveSession(this.dataDir(), this.session);
    if (!stored) {
      this.log.debug('Could not store the session, the next start will log in again');
    }
    return stored;
  }

  /**
   * Try to continue the session of the previous adapter run.
   */
  async restoreSession() {
    const stored = loadSession(this.dataDir());
    if (!stored) {
      return;
    }

    // Use the stored access token while it is still good for a few minutes. A
    // refresh right after a restart is what the cloud answers with 429.
    const remaining = stored.expiresAt - Date.now();
    if (stored.accessToken && remaining > 5 * 60 * 1000) {
      this.session = {
        accessToken: stored.accessToken,
        refreshToken: stored.refreshToken,
        expiresIn: Math.floor(remaining / 1000),
      };
      this.log.info(
        'Continued the stored session, the access token is valid for ' +
          Math.round(remaining / 60000) +
          ' more minutes',
      );
      return;
    }

    this.session = { refreshToken: stored.refreshToken };
    // The appliance list is not known yet, so the caller connects the websocket.
    const result = await this.refreshToken({ reconnect: false });
    if (this.session.accessToken) {
      this.log.info('Continued the stored session without a new login');
      return;
    }
    // Only a rejected token is a dead token. A rate limit or a network problem
    // must not throw away a session that is still valid.
    if (result.status === 400 || result.status === 401) {
      this.log.info('The stored session was rejected, logging in again');
      clearSession(this.dataDir());
    } else {
      this.log.info('Could not reuse the stored session (' + result.status + '), logging in again and keeping it');
    }
    this.session = {};
  }

  /**
   * Log in with email and password: Gigya login, Gigya JWT, then the OCP token exchange.
   */
  async login() {
    const brand = this.config.type;
    const loginResponse = await this.requestClient(
      gigyaLoginRequest(this.urls.gigya, brand, this.config.username, this.config.password),
    )
      .then(res => {
        this.logDebugData(res.data);
        return res.data;
      })
      .catch(error => {
        this.logRequestError('Login request failed', error);
        this.reportLoginFailure(classifyLoginAnswer(undefined, error));
      });
    if (!loginResponse) {
      this.setStateChanged('info.connection', false, true);
      return;
    }
    const sessionInfo = loginResponse.sessionInfo;
    if (!sessionInfo || !sessionInfo.sessionToken || !sessionInfo.sessionSecret) {
      // Gigya can also report a wrong user name or password as a body without a
      // session instead of a rejected request.
      this.reportUnusableResponse('Login failed, the answer carries no session', loginResponse);
      this.reportLoginFailure(classifyLoginAnswer(loginResponse));
      this.setStateChanged('info.connection', false, true);
      return;
    }

    const jwtUrl = this.urls.gigya + '/accounts.getJWT';
    const data = {
      apiKey: BRANDS[brand].apikey,
      fields: 'country',
      format: 'json',
      httpStatusCodes: 'true',
      nonce: Date.now(),
      oauth_token: sessionInfo.sessionToken,
      sdk: 'Android_6.2.1',
      targetEnv: 'mobile',
      timestamp: Date.now(),
    };
    data.sig = createSignature(sessionInfo.sessionSecret, 'POST', jwtUrl, data);

    const jwt = await this.requestClient({
      method: 'post',
      url: jwtUrl,
      headers: {
        connection: 'close',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      data: data,
    })
      .then(res => {
        this.logDebugData(res.data);
        return res.data;
      })
      .catch(error => {
        this.logRequestError('Login token request failed', error);
      });
    if (!jwt) {
      this.log.error(
        'Login failed: the account service accepted the password but handed out no login token. Restart the instance; if this repeats, the error above shows the answer of the cloud.',
      );
      this.loginProblem = 'incomplete';
      this.setStateChanged('info.connection', false, true);
      return;
    }
    if (!jwt.id_token) {
      this.reportUnusableResponse('Login failed, the answer carries no id_token', jwt);
      this.loginProblem = 'incomplete';
      this.setStateChanged('info.connection', false, true);
      return;
    }
    await this.requestClient(
      tokenRequest(
        this.urls.api,
        brand,
        { grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', id_token: jwt.id_token },
        { 'Origin-Country-Code': 'DE' },
      ),
    )
      .then(res => {
        this.logDebugData(res.data);
        const session = normalizeSession(res.data);
        if (!session || !session.accessToken) {
          this.reportUnusableResponse('Login failed, the answer carries no access token', res.data);
          this.loginProblem = 'incomplete';
          this.setStateChanged('info.connection', false, true);
          return;
        }
        this.session = session;
        this.log.info('Login successful');
        this.loginProblem = null;
        this.storeSession();
        this.setStateChanged('info.connection', true, true);
      })
      .catch(error => {
        this.logRequestError('Token exchange failed', error);
        this.loginProblem = 'incomplete';
      });
  }

  /**
   * Log what to check after a refused Gigya login, and keep it for the page "Health".
   *
   * @param {ReturnType<typeof classifyLoginAnswer>} outcome
   */
  reportLoginFailure(outcome) {
    const problem = outcome === 'ok' ? 'failed' : outcome;
    this.log.error(LOGIN_FAILURE_HINTS[problem]);
    this.loginProblem = problem;
  }

  async getDeviceList() {
    try {
      const res = await this.requestClient({
        method: 'get',
        url:
          this.urls.api +
          '/api-federation/api/v2/api-federation?includeApplianceInfo=true&includeProductCard=true&includeOcpAppliances=true',
        headers: this.apiHeaders(),
      });
      this.logDebugData(res.data);
      const appliances = res.data && res.data.applianceDataResults;
      if (!Array.isArray(appliances)) {
        // Keep whatever the last run found: an answer we cannot read is not the
        // same as an account without appliances, and the next poll tries again.
        this.reportUnusableResponse('The appliance list has no applianceDataResults', res.data);
        return;
      }

      this.log.info('Found ' + appliances.length + ' devices');
      for (const device of appliances) {
        const rawId = device && device.applianceId;
        if (typeof rawId !== 'string' || !rawId) {
          // One unusable entry must not cost the other appliances their tree.
          this.log.warn('Skipped an appliance without an applianceId: ' + stringifyRedactedData(device));
          continue;
        }
        const id = sanitizeObjectId(rawId);

        this.deviceArray.push(rawId);
        this.deviceIdMap[id] = rawId;
        const name = (device.applianceData && device.applianceData.applianceName) || rawId;
        this.applianceNames[id] = String(name);
        await this.extendObject(id, {
          type: 'device',
          common: {
            name: name,
          },
          native: {},
        });
        await this.extendObject(id + '.remote', {
          type: 'channel',
          common: {
            name: 'Remote Controls',
          },
          native: {},
        });
        await migrateDevice(this, rawId, id, device);
        await this.stampReportedTimestamps(id, device);
        await this.applyStatus(id, device);
        await this.setupCapabilities(id, rawId);
      }
    } catch (error) {
      this.logRequestError('Could not fetch the appliance list', error);
    }
  }

  /**
   * Fetch the capability document of an appliance and build the `capabilities` tree,
   * the `remote` buttons and the `control` states from it.
   *
   * @param {string} id - sanitized ioBroker device id
   * @param {string} rawId - appliance id as the cloud sends it
   */
  async setupCapabilities(id, rawId) {
    this.log.debug('Fetch capabilities for ' + id);
    try {
      const res = await this.requestClient({
        method: 'get',
        url: this.urls.api + '/appliance/api/v2/appliances/' + rawId + '/capabilities?includeConstants=true',
        headers: this.apiHeaders(),
      });
      this.logDebugData(res.data);
      if (!res.data) {
        return;
      }
      await removeCollapsedValueChannels(this, id);
      // Every collapsed map keeps the key it had, which the cloud always calls
      // `values`, so one role covers them all.
      await this.parseJson(id + '.capabilities', collapseValueLists(res.data), { roles: { values: 'json' } });
      await this.createRemoteStates(id, res.data);
      await this.createControlStates(id, res.data);
    } catch (error) {
      this.log.info('Capabilities for ' + id + ' not found');
      error && error.response && this.log.debug(stringifyRedactedData(error.response.data));
    }
  }

  /**
   * Poll every appliance. Several triggers ask for a poll, so one that is still in flight
   * is shared instead of running a second one next to it.
   *
   * @returns {Promise<void>}
   */
  updateDevices() {
    if (!this.runningUpdate) {
      this.runningUpdate = this.pollDevices().finally(() => {
        this.runningUpdate = null;
      });
    }
    return this.runningUpdate;
  }

  async pollDevices() {
    for (const rawId of this.deviceArray) {
      const url = this.urls.api + '/appliance/api/v2/appliances/' + rawId;
      try {
        const res = await this.requestClient({ method: 'get', url: url, headers: this.apiHeaders() });
        this.logDebugData(res.data);
        if (res.data) {
          await this.applyStatus(sanitizeObjectId(rawId), res.data);
        }
      } catch (error) {
        if (error && error.response && error.response.status === 401) {
          this.log.debug(stringifyRedactedData(error.response.data));
          this.log.info('status receive 401 error. Refresh Token in 60 seconds');
          this.refreshTokenTimeout && this.clearTimeout(this.refreshTokenTimeout);
          this.refreshTokenTimeout = this.setTimeout(() => {
            this.refreshToken();
          }, 1000 * 60);
          continue;
        }
        if (isTransientFetchError(error)) {
          const status = error.response?.status || error.code || error.message;
          this.log.warn('Temporary API fetch failed for ' + url + ': ' + status);
          error.response && this.log.debug(stringifyRedactedData(error.response.data));
          continue;
        }
        this.logRequestError('Failed to fetch ' + url, error);
      }
    }
  }

  stopWebSocketPing() {
    this.webSocketPingInterval && this.clearInterval(this.webSocketPingInterval);
    this.webSocketPingInterval = null;
  }

  /**
   * Ping the connection regularly, and replace one that no longer answers.
   *
   * @param {import('ws').WebSocket} socket
   */
  startWebSocketPing(socket) {
    this.stopWebSocketPing();
    let answered = true;
    socket.on('pong', () => {
      answered = true;
    });
    this.webSocketPingInterval = this.setInterval(() => {
      if (!answered) {
        this.log.debug('WebSocket did not answer the ping');
        // Emits `close`, which schedules the reconnect.
        socket.terminate();
        return;
      }
      answered = false;
      socket.ping();
    }, WS_PING_INTERVAL_MS);
  }

  connectWebSocket() {
    this.stopWebSocketPing();
    if (this.reconnectWebSocketTimeout) {
      this.clearTimeout(this.reconnectWebSocketTimeout);
      this.reconnectWebSocketTimeout = null;
    }
    // Drop the predecessor before closing it. The handlers below ignore a socket
    // that is not the current one, and clearing the reference first makes that true
    // no matter whether the close event arrives synchronously or on a later tick.
    const previous = this.ws;
    this.ws = null;
    if (previous) {
      try {
        previous.close();
      } catch (e) {
        this.log.debug('ws.close() failed: ' + e);
      }
    }
    const socket = new WebSocket(this.urls.ws + '/', {
      perMessageDeflate: false,
      headers: {
        'x-api-key': BRANDS[this.config.type]['x-api-key'],
        Authorization: 'Bearer ' + this.session.accessToken,
        appliances: JSON.stringify(this.deviceArray.map(id => ({ applianceId: id }))),
        version: '2',
        Upgrade: 'websocket',
        Connection: 'Upgrade',
        'User-Agent': 'okhttp/4.10.0',
      },
    });
    this.ws = socket;
    socket.on('open', () => {
      if (this.ws !== socket) {
        return;
      }
      // Reconnects are routine, with every new token and after 600 s idle, so they stay out
      // of the `info` log; `info.connection` carries the state worth watching.
      this.log.debug('WebSocket connected');
      this.startWebSocketPing(socket);
    });
    socket.on('message', async (data, isBinary) => {
      // Nothing awaits this listener, so a rejection here would end up as an
      // unhandled rejection - which Node turns into a dead adapter process.
      try {
        await this.handleWebSocketMessage(isBinary ? data : data.toString());
      } catch (error) {
        this.log.error('Could not process the WebSocket message: ' + ((error && error.message) || String(error)));
      }
    });
    socket.on('close', () => {
      // A socket that has already been replaced must stay silent. Deciding this by
      // identity instead of a flag matters because closing a socket that is not
      // open emits no close event at all: a flag armed for it would still be set
      // when the successor dies, and would swallow the only reconnect that counts.
      if (this.ws !== socket) {
        return;
      }
      this.stopWebSocketPing();
      this.log.debug('WebSocket closed');
      this.scheduleWebSocketReconnect();
    });
    socket.on('error', async error => {
      const message = String(error);
      this.log.error('WebSocket error: ' + message);
      const current = this.ws === socket;
      // A 403 on the upgrade means the access token died before its refresh timer
      // fired. Reconnecting with that same dead token only repeats the 403 until the
      // timer arrives - 3 min 41 s without a push on the live host on 2026-09-03 -
      // so refresh first; refreshToken() reconnects and reschedules by itself.
      // Dropping the reference before the close keeps the close handler from arming
      // a reconnect that would race the refresh with the token that just failed.
      const reauthenticate =
        current &&
        message.includes('403') &&
        !this.unloading &&
        Date.now() - this.lastWebSocketAuthRefresh > WS_AUTH_REFRESH_MIN_GAP_MS;
      if (reauthenticate) {
        this.ws = null;
      }
      try {
        socket.close();
      } catch (e) {
        this.log.debug('ws.close() failed: ' + e);
      }
      if (!current) {
        return;
      }
      if (reauthenticate) {
        this.lastWebSocketAuthRefresh = Date.now();
        try {
          const refreshed = await this.refreshToken();
          if (refreshed && refreshed.ok) {
            return;
          }
        } catch (e) {
          // Nothing awaits this listener; a rejection would end the process.
          this.log.error('Could not refresh the token after the WebSocket was rejected: ' + e);
        }
      }
      this.scheduleWebSocketReconnect();
    });
  }

  /**
   * Write a WebSocket push into the object tree.
   *
   * @param {any} dataString - the raw message
   */
  async handleWebSocketMessage(dataString) {
    let json;
    try {
      json = JSON.parse(dataString);
    } catch (error) {
      this.log.error('Could not parse the WebSocket message: ' + (error && error.message));
      return;
    }
    this.logDebugData(json);
    if (json.applianceId) {
      await this.applyStatus(sanitizeObjectId(json.applianceId), json);
    }
    if (json.Payload && json.Payload.Appliances) {
      for (const appliance of json.Payload.Appliances) {
        await this.parseJson(appliance.ApplianceId + '.events', appliance.Metrics, {
          channelName: 'Live Events',
        });
        // The metrics are the same fields the poll reports, only pushed as they
        // change. Without this they would live in `events` alone and the reported
        // tree - and with it every derived and control state - would stay as stale
        // as the last poll.
        const reported = metricsToReported(appliance.Metrics);
        if (Object.keys(reported).length) {
          await this.applyStatus(sanitizeObjectId(appliance.ApplianceId), {
            properties: { reported: reported },
          });
        }
      }
    }
  }

  scheduleWebSocketReconnect() {
    if (this.unloading || !this.session.accessToken) {
      return;
    }
    if (this.reconnectWebSocketTimeout) {
      this.clearTimeout(this.reconnectWebSocketTimeout);
    }
    this.log.debug('Reconnect WebSocket in 5 seconds');
    this.reconnectWebSocketTimeout = this.setTimeout(() => {
      this.connectWebSocket();
    }, 5000);
  }

  /**
   * @param {{reconnect?: boolean}} [options] - set `reconnect: false` during startup,
   * where the appliance list is not known yet and the caller connects itself
   */
  async refreshToken(options = {}) {
    const reconnect = options.reconnect !== false;
    return await this.requestClient(
      tokenRequest(this.urls.api, this.config.type, {
        grant_type: 'refresh_token',
        refresh_token: this.session.refreshToken,
      }),
    )
      .then(res => {
        this.logDebugData(res.data);
        this.session = normalizeSession(res.data);
        this.log.debug('Refresh Token successful');
        this.loginProblem = null;
        this.storeSession();
        if (this.unloading) {
          // A refresh that was already in flight when the adapter stopped must not
          // start a socket and a timer that nothing will clean up any more.
          return { ok: true, status: res.status };
        }
        this.setStateChanged('info.connection', true, true);
        if (reconnect) {
          // Reconnect the websocket with the new access token and reschedule the next refresh.
          this.connectWebSocket();
          this.scheduleRefreshToken();
        }
        return { ok: true, status: res.status };
      })
      .catch(error => {
        this.logRequestError('Could not refresh the token', error);
        this.setStateChanged('info.connection', false, true);
        const status = error.response ? error.response.status : error.code || 'error';
        // Only a rejected token is a dead session, as in restoreSession(): nothing logs in
        // again after it, while a rate limit or a network problem passes with a later refresh.
        if (status === 400 || status === 401) {
          this.loginProblem = 'sessionRejected';
        }
        return { ok: false, status: status };
      });
  }

  async logout() {
    if (!this.session) {
      return;
    }
    await this.requestClient({
      method: 'post',
      // Shorter than the default timeout: logout runs during unload, which js-controller
      // aborts after stopTimeout (3 s).
      timeout: LOGOUT_TIMEOUT_MS,
      url: this.urls.api + '/one-account-authorization/api/v1/token/revoke',
      headers: this.apiHeaders({
        'User-Agent': 'Electrolux/2.17 android/13',
        'Content-Type': 'application/json',
      }),
      data: {
        token: this.session.refreshToken,
        revokeAll: false,
      },
    })
      .then(res => {
        this.logDebugData(res.data);
        this.log.info('Logout successful');
      })
      .catch(error => {
        this.logRequestError('Logout failed', error);
      });
  }

  /**
   * Translate a text of the settings page into the system language.
   *
   * json-config 10 alerts the text mapped to a success answer and then the raw answer again, and
   * admin 8 shows only the last of the two, so a success text has to arrive already translated.
   *
   * @param {string} key key in admin/i18n
   * @returns {Promise<string>}
   */
  async translate(key) {
    const config = await this.getForeignObjectAsync('system.config').catch(() => null);
    for (const language of [config && config.common && config.common.language, 'en']) {
      if (typeof language !== 'string' || !/^[a-z]{2}(-[a-z]{2})?$/.test(language)) {
        continue;
      }
      try {
        const translated = require('./admin/i18n/' + language + '.json')[key];
        if (typeof translated === 'string' && translated) {
          return translated;
        }
      } catch {
        // no file for this language
      }
    }
    return key;
  }

  /**
   * Answers `getHealth` of admin (page "Health", admin 8.4.0 and later) from what the adapter
   * knows right now, and the "Test login" button of the settings page. The login test tries only
   * the Gigya login, with the values typed into the page, so a wrong email, password or app shows
   * up before saving. The running session is not touched, and neither the password nor the
   * answer is logged.
   *
   * @param {ioBroker.Message} obj
   */
  async onMessage(obj) {
    if (!obj || !obj.callback) {
      return;
    }
    const reply = answer => this.sendTo(obj.from, obj.command, answer, obj.callback);
    if (obj.command === 'getHealth') {
      // The message carries only the system language; the findings bring English and German.
      reply(
        healthFindings({
          configProblem: this.configProblem,
          loginProblem: this.loginProblem,
          appliances: Object.keys(this.applianceNames).map(id => ({
            subject: this.namespace + '.' + id,
            name: this.applianceNames[id],
            connectionState: this.connectionStates[id],
          })),
        }),
      );
      return;
    }
    if (obj.command !== 'testLogin') {
      return;
    }
    const message =
      obj.message && typeof obj.message === 'object' ? /** @type {Record<string, unknown>} */ (obj.message) : {};
    const username = typeof message.username === 'string' ? message.username.trim() : '';
    const password = typeof message.password === 'string' ? message.password : '';
    const type = typeof message.type === 'string' && Object.hasOwn(BRANDS, message.type) ? message.type : '';
    if (!username || !password || !type || username.length > 254 || password.length > 1024) {
      reply({ error: 'loginMissing' });
      return;
    }
    if (this.loginTestRunning) {
      reply({ error: 'loginBusy' });
      return;
    }
    this.loginTestRunning = true;
    try {
      /** @type {any} */
      let data;
      /** @type {any} */
      let failure;
      try {
        const res = await this.requestClient(gigyaLoginRequest(this.urls.gigya, type, username, password));
        data = res && res.data;
      } catch (error) {
        failure = error;
      }
      const outcome = classifyLoginAnswer(data, failure);
      if (outcome !== 'ok') {
        const status = failure && failure.response ? failure.response.status : (failure && failure.code) || '';
        const code =
          (failure && failure.response && failure.response.data && failure.response.data.errorCode) ||
          (data && data.errorCode) ||
          '';
        this.log.info(
          'Login test from the settings page: ' +
            outcome +
            (status ? ' (' + status + ')' : '') +
            (code ? ' ' + code : ''),
        );
      }
      const answers = {
        ok: { result: await this.translate('loginOk') },
        rejected: { error: 'loginRejected' },
        failed: { error: 'loginFailed' },
        unreachable: { error: 'loginUnreachable' },
      };
      reply(answers[outcome]);
    } finally {
      this.loginTestRunning = false;
    }
  }

  /**
   * Is called when adapter shuts down - callback has to be called under any circumstances!
   *
   * @param {() => void} callback
   */
  async onUnload(callback) {
    try {
      this.unloading = true;
      this.setStateChanged('info.connection', false, true);
      // Stop all timers and the socket before the logout request, so nothing can
      // rearm itself while the request is still in flight.
      this.refreshTimeout && this.clearTimeout(this.refreshTimeout);
      this.refreshTokenTimeout && this.clearTimeout(this.refreshTokenTimeout);
      this.reconnectWebSocketTimeout && this.clearTimeout(this.reconnectWebSocketTimeout);
      this.updateInterval && this.clearTimeout(this.updateInterval);
      this.stopWebSocketPing();
      for (const { timer } of this.endPolls.values()) {
        this.clearTimeout(timer);
      }
      this.endPolls.clear();
      if (this.ws) {
        try {
          this.ws.close();
        } catch (e) {
          this.log.debug('ws.close() failed: ' + e);
        }
      }
      // Keep the session for the next start. Revoking it here would force a fresh
      // Gigya login on every restart, which is what runs an account into the
      // cloud's rate limit. Only hand the token back when it cannot be stored.
      // Without a token there is nothing to store and nothing to revoke; the
      // revoke request would only earn a 400 from the cloud.
      if (this.session.refreshToken && !this.storeSession()) {
        await this.logout();
      }

      callback();
    } catch (e) {
      this.log.error('Error onUnload: ' + e);
      callback();
    }
  }

  /**
   * Is called if a subscribed state changes
   *
   * @param {string} id
   * @param {ioBroker.State | null | undefined} state
   */
  async onStateChange(id, state) {
    if (!state || state.ack) {
      return;
    }
    const safeDeviceId = id.split('.')[2];
    const deviceId = this.deviceIdMap[safeDeviceId] || safeDeviceId;
    const capability = this.capabilityIdMap[id];
    if (!capability && id.split('.')[3] !== 'remote') {
      return;
    }

    /** @type {any} */
    let data;
    if (capability) {
      let programUID;
      if (capability.container === 'userSelections') {
        // The control state already carries a program the cloud just accepted, while the
        // reported one follows with the next update. Sending that would undo the choice.
        const selected = await this.getStateAsync(safeDeviceId + '.control.userSelections_programUID');
        const program =
          selected && selected.ack && selected.val
            ? selected
            : await this.getStateAsync(safeDeviceId + '.status.properties.reported.userSelections.programUID');
        programUID = program ? program.val : undefined;
        if (!programUID) {
          this.log.debug('No programUID known for ' + safeDeviceId + ', sending the change without it');
        }
      }
      data = buildCommandPayload(capability, state.val, programUID);
    } else {
      // The object id segment is sanitized; the API expects the raw command name.
      const { command, container } = this.commandIdMap[id] || { command: id.split('.')[4], container: null };

      if (command === 'Refresh') {
        await this.updateDevices();
        await this.releaseButton(id);
        return;
      }
      data = buildCommandPayload({ container, key: 'executeCommand', kind: 'plain' }, command);
      if (command === 'CustomCommand') {
        try {
          data = JSON.parse(String(state.val));
        } catch (error) {
          this.log.error('Could not parse the CustomCommand payload: ' + (error && error.message));
          return;
        }
      }
    }

    // Read from the payload, so a CustomCommand is checked like a button.
    const containers = Object.keys(data || {}).filter(
      key => /^\w+$/.test(key) && data[key] && typeof data[key] === 'object',
    );
    await this.warnIfRemoteControlDisabled(safeDeviceId, containers);
    const accepted = await this.sendCommand(deviceId, data);
    // A button is momentary. Every boolean below `remote` is one, and so is a
    // capability that carries a single value, while a switch such as
    // `control.cavityLight` is a setting and keeps what was written.
    const isButton = capability ? capability.kind === 'const' : typeof state.val === 'boolean';
    if (isButton) {
      await this.releaseButton(id);
    } else if (accepted) {
      await this.setStateAsync(id, capability && clearsTime(capability, state.val) ? null : state.val, true);
      if (capability && PROGRAM_SELECTORS.includes(capability.key)) {
        await this.applySelectedProgram(safeDeviceId, capability.container, String(state.val));
      }
    }

    if (this.refreshTimeout) {
      this.clearTimeout(this.refreshTimeout);
    }
    this.refreshTimeout = this.setTimeout(async () => {
      await this.updateDevices();
    }, 20 * 1000);
  }
}

if (require.main !== module) {
  // Export the constructor in compact mode
  /**
   * @param {Partial<utils.AdapterOptions>} [options={}]
   */
  module.exports = options => new ElectroluxAeg(options);
} else {
  // otherwise start the instance directly
  new ElectroluxAeg();
}
