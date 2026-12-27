'use strict';

const { listMembers, offeredValues } = require('./capabilities');
const { createIdRegistry, nameMember } = require('./objectIds');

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
  return listMembers(capabilities)
    .members.filter(({ key }) => key === 'executeCommand')
    .flatMap(({ container, definition }) => offeredValues(definition).map(command => ({ command, container })));
}

/**
 * Ids of the buttons version 1.1.0 created for commands the appliance marks as disabled.
 *
 * @param {any} capabilities - `/capabilities` response
 * @param {string} remotePath - object id of the remote channel
 * @param {Array<{objectId: string}>} states - what is created now
 * @returns {string[]}
 */
function obsoleteRemoteIds(capabilities, remotePath, states) {
  const current = new Set(states.map(state => state.objectId));
  const { values } = (capabilities && capabilities.executeCommand) || {};
  return Object.keys(values && typeof values === 'object' ? values : {})
    .map(command => remotePath + '.' + nameMember(null, command).idPart)
    .filter(objectId => !current.has(objectId));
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
 * @returns {{states: Array<{objectId: string, command: string, container: string|null, object: ioBroker.SettableStateObject}>, collisions: import('./objectIds').Collision[]}}
 */
function buildRemoteStates(remoteArray, remotePath) {
  /** @type {Array<{objectId: string, command: string, container: string|null, object: ioBroker.SettableStateObject}>} */
  const states = [];
  const { claim, collisions } = createIdRegistry();

  for (const remote of remoteArray) {
    const container = remote.container || null;
    const { fullName, idPart, label } = nameMember(container, remote.command);
    const objectId = remotePath + '.' + idPart;
    if (!claim(objectId, fullName)) {
      continue;
    }

    const role = remote.role || 'button';
    states.push({
      objectId,
      command: remote.command,
      container,
      object: {
        type: 'state',
        common: {
          name: remote.name || label,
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
  obsoleteRemoteIds,
};
