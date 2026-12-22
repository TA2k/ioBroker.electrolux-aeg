'use strict';

const { IGNORED_CONTAINERS } = require('./capabilities');
const { sanitizeObjectId } = require('./objectIds');

/**
 * Collect the `executeCommand` values of an appliance.
 *
 * Most appliances have one at the top level. A double oven has one per cavity and a
 * fridge one for its ice maker, and those have to be sent inside their container.
 *
 * @param {any} capabilities - `/capabilities` response
 * @returns {Array<{command: string, container: string|null}>}
 */
function collectExecuteCommands(capabilities) {
  /**
   * @param {any} source
   * @param {string|null} container
   */
  const read = (source, container) => {
    const values = source && source.executeCommand && source.executeCommand.values;
    return Object.keys(values && typeof values === 'object' ? values : {}).map(command => ({ command, container }));
  };
  const result = read(capabilities, null);
  for (const [key, value] of Object.entries(capabilities)) {
    if (key !== 'executeCommand' && !IGNORED_CONTAINERS.has(key)) {
      result.push(...read(value, key));
    }
  }
  return result;
}

/**
 * Build the ioBroker state objects for the remote command channel.
 *
 * Command names come from the cloud API (`executeCommand.values`), so they are
 * untrusted input and must be sanitized before they are used as an object id.
 * The raw name is returned alongside the id, because the command sent back to
 * the API has to be the raw one.
 *
 * @param {Array<{command: string, container?: string|null, name?: string, type?: string, role?: string, def?: any}>} remoteArray
 * @param {string} remotePath - object id of the remote channel, e.g. `<device>.remote`
 * @returns {{states: Array<{objectId: string, command: string, container: string|null, object: ioBroker.SettableStateObject}>, collisions: Array<{objectId: string, command: string, existing: string}>}}
 */
function buildRemoteStates(remoteArray, remotePath) {
  /** @type {Array<{objectId: string, command: string, container: string|null, object: ioBroker.SettableStateObject}>} */
  const states = [];
  /** @type {Array<{objectId: string, command: string, existing: string}>} */
  const collisions = [];
  /** @type {Map<string, string>} */
  const seen = new Map();

  for (const remote of remoteArray) {
    const container = remote.container || null;
    const fullName = container ? container + '/' + remote.command : remote.command;
    const objectId = remotePath + '.' + sanitizeObjectId(container ? container + '_' + remote.command : remote.command);
    const existing = seen.get(objectId);
    if (existing !== undefined) {
      if (existing !== fullName) {
        collisions.push({ objectId, command: fullName, existing });
      }
      continue;
    }
    seen.set(objectId, fullName);

    const role = remote.role || 'button';
    states.push({
      objectId,
      command: remote.command,
      container,
      object: {
        type: 'state',
        common: {
          name: remote.name || (container ? container + ' ' + remote.command : remote.command),
          type: /** @type {ioBroker.CommonType} */ (remote.type || 'boolean'),
          role,
          def: remote.def == null ? false : remote.def,
          write: true,
          // States with role `button` are write-only per ioBroker state role spec.
          read: role !== 'button',
        },
        native: {},
      },
    });
  }

  return { states, collisions };
}

/**
 * The remote commands every appliance gets, before the `executeCommand` values of its
 * capabilities. The CustomCommand default is an example payload of a washing machine.
 */
const BASE_REMOTE_COMMANDS = [
  { command: 'Refresh', name: 'True = Refresh' },
  {
    command: 'CustomCommand',
    name: 'Send Custom Command',
    type: 'string',
    role: 'json',
    def: `{
    "userSelections": {
        "programUID": "QUICK_20_MIN_PR_20MIN3KG",
        "analogTemperature": "30_CELSIUS",
        "analogSpinSpeed": "1200_RPM",
        "EWX1493A_anticreaseNoSteam": false,
        "EWX1493A_anticreaseWSteam": false,
        "EWX1493A_nightCycle": false,
        "EWX1493A_pod": false,
        "EWX1493A_preWashPhase": false,
        "EWX1493A_rinseHold": false,
        "EWX1493A_stain": false,
        "EWX1493A_tcSensor": false,
        "EWX1493A_wmEconomy": false,
        "extraRinseNumber": "NONE",
        "steamValue": "STEAM_OFF",
        "timeManagerLevel": "NORMAL"
    }
}`,
  },
];

module.exports = {
  BASE_REMOTE_COMMANDS,
  buildRemoteStates,
  collectExecuteCommands,
};
