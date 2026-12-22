'use strict';

const { createIdRegistry, nameMember } = require('./objectIds');
const { STATE_META } = require('./stateMeta');

/**
 * Capabilities that are handled elsewhere and must not become control states.
 * `executeCommand` is turned into buttons by `lib/remoteCommands.js`.
 */
const IGNORED_CAPABILITIES = new Set(['executeCommand']);

/**
 * Containers that are never turned into control states or remote buttons.
 *
 * `networkInterface` carries the connectivity commands of the appliance, among
 * them `startUpCommand: {UNINSTALL}`, which unregisters the appliance from the
 * account. None of that belongs on a button in a home automation tree.
 */
const IGNORED_CONTAINERS = new Set(['networkInterface']);

const NUMBER_TYPES = new Set(['number', 'int', 'temperature']);

function isLeaf(value) {
  return !!value && typeof value === 'object' && typeof value.access === 'string' && typeof value.type === 'string';
}

function isOnOff(values) {
  const keys = Object.keys(values || {});
  return keys.length === 2 && keys.every((key) => ['ON', 'OFF'].includes(String(key).toUpperCase()));
}

/**
 * Translate a single capability definition into the common part of an ioBroker
 * state object.
 *
 * The cloud describes every capability with `access` (read / readwrite / write /
 * constant), `type` (string, int, number, temperature, boolean, alert) and
 * optionally a `values` map or `min` / `max` / `step`. Read-only and constant
 * capabilities are skipped: they already appear in the status tree.
 *
 * @param {string} key - capability name
 * @param {string|null} container - parent capability name, e.g. `userSelections`
 * @param {any} definition - capability definition
 * @returns {{kind: string, constValue?: string, common: Record<string, any>}|null}
 */
function describeCapability(key, container, definition) {
  const access = definition.access;
  if (access !== 'readwrite' && access !== 'write') {
    return null;
  }
  const type = definition.type;
  if (type === 'alert') {
    return null;
  }
  const values = definition.values && typeof definition.values === 'object' ? definition.values : null;
  const valueKeys = values ? Object.keys(values) : [];
  const name = nameMember(container, key).label;
  const readable = access !== 'write';

  // A write-only capability with a single value is a trigger, not a choice.
  if (access === 'write' && valueKeys.length === 1) {
    return {
      kind: 'const',
      constValue: valueKeys[0],
      // States with role `button` are write-only per ioBroker state role spec.
      common: { name: name, type: 'boolean', role: 'button', def: false, read: false, write: true },
    };
  }

  if (values && isOnOff(values)) {
    return {
      kind: 'onoff',
      common: { name: name, type: 'boolean', role: 'switch', read: readable, write: true },
    };
  }

  if (valueKeys.length > 0) {
    /** @type {Record<string, string>} */
    const states = {};
    for (const value of valueKeys) {
      states[value] = value;
    }
    return {
      kind: 'plain',
      // ioBroker has no generic `level.mode`; the `level.mode.*` roles are all number
      // typed, so a writable selection stays a text state with a states map.
      common: { name: name, type: 'string', role: 'text', states: states, read: readable, write: true },
    };
  }

  if (NUMBER_TYPES.has(type)) {
    /** @type {Record<string, any>} */
    const common = {
      name: name,
      type: 'number',
      role: type === 'temperature' ? 'level.temperature' : 'level',
      read: readable,
      write: true,
    };
    if (typeof definition.min === 'number') {
      common.min = definition.min;
    }
    if (typeof definition.max === 'number') {
      common.max = definition.max;
    }
    // A step of 0 marks a fixed value and is no step a slider could use.
    if (Number.isFinite(definition.step) && definition.step > 0) {
      common.step = definition.step;
    }
    if (type === 'temperature') {
      common.unit = key.endsWith('F') ? '°F' : '°C';
    } else if (STATE_META[key] && STATE_META[key].unit && STATE_META[key].type === 'number') {
      // A writable duration is the same quantity as the reported one, so it gets
      // the same unit instead of being a bare number.
      common.unit = STATE_META[key].unit;
    }
    return { kind: 'plain', common: common };
  }

  if (type === 'boolean') {
    return {
      kind: 'plain',
      common: { name: name, type: 'boolean', role: 'switch', read: readable, write: true },
    };
  }

  if (type === 'string') {
    return {
      kind: 'plain',
      common: { name: name, type: 'string', role: 'text', read: readable, write: true },
    };
  }

  return null;
}

/**
 * @typedef {{min: number, max: number, step: number}} Range
 * @typedef {{default: Range, programs: Map<string, Range>}} ProgramRanges
 * @typedef {{objectId: string, container: string|null, key: string, kind: string, constValue?: string, ranges?: ProgramRanges, object: ioBroker.SettableStateObject}} ControlState
 */

/**
 * @param {any} definition
 * @returns {{min: number, max: number, step?: number}|null}
 */
function readRange(definition) {
  if (!definition || typeof definition !== 'object' || definition.disabled === true) {
    return null;
  }
  const { min, max, step } = definition;
  if (!Number.isFinite(min) || !Number.isFinite(max) || min > max) {
    return null;
  }
  // A program with a fixed temperature reports a step of 0, which no slider can use.
  return Number.isFinite(step) && step > 0 ? { min, max, step } : { min, max };
}

/**
 * Collect the range every program allows for a temperature.
 *
 * An oven declares its target temperature without a range and puts the real one behind
 * each program. The default covers the time no known program is selected: the range of
 * the capability itself, or else the widest one of all programs.
 *
 * Every range carries a step. `extendObject` merges, so a range without one would leave
 * the step of the previous program in the object.
 *
 * @param {string} key - capability name
 * @param {any} definition - capability definition
 * @param {any} program - definition of the `program` capability next to it
 * @returns {ProgramRanges|undefined}
 */
function collectProgramRanges(key, definition, program) {
  const values = program && program.values;
  if (definition.type !== 'temperature' || !values || typeof values !== 'object') {
    return undefined;
  }
  /** @type {Map<string, NonNullable<ReturnType<typeof readRange>>>} */
  const declared = new Map();
  for (const [name, overrides] of Object.entries(values)) {
    const range = readRange(overrides && overrides[key]);
    if (range) {
      declared.set(name, range);
    }
  }
  if (!declared.size) {
    return undefined;
  }
  const ranges = [...declared.values()];
  const steps = ranges.flatMap(range => (range.step === undefined ? [] : [range.step]));
  const own = readRange(definition);
  const step = (own && own.step) || (steps.length ? Math.min(...steps) : 1);
  const fallback = own || {
    min: Math.min(...ranges.map(range => range.min)),
    max: Math.max(...ranges.map(range => range.max)),
  };
  return {
    default: { step, ...fallback },
    programs: new Map([...declared].map(([name, range]) => [name, { step, ...range }])),
  };
}

/**
 * Build the control states for every writable capability of an appliance.
 *
 * Capability names come from the cloud, so they are untrusted input and are
 * sanitized before use as an object id. The raw container / key pair is kept,
 * because the command payload has to use the raw names.
 *
 * @param {any} capabilities - `/capabilities` response
 * @param {string} controlPath - object id of the control channel, e.g. `<device>.control`
 * @returns {{states: ControlState[], skipped: string[], collisions: import('./objectIds').Collision[]}}
 */
function buildCapabilityStates(capabilities, controlPath) {
  /** @type {ControlState[]} */
  const states = [];
  /** @type {string[]} */
  const skipped = [];
  const { claim, collisions } = createIdRegistry();

  if (!capabilities || typeof capabilities !== 'object') {
    return { states, skipped, collisions };
  }

  /**
   * @param {string} key
   * @param {string|null} container
   * @param {any} definition
   */
  const add = (key, container, definition) => {
    if (IGNORED_CAPABILITIES.has(key)) {
      return;
    }
    const described = describeCapability(key, container, definition);
    if (!described) {
      return;
    }
    const { fullName, idPart } = nameMember(container, key);
    const objectId = controlPath + '.' + idPart;
    if (!claim(objectId, fullName)) {
      return;
    }
    const siblings = container ? capabilities[container] : capabilities;
    const ranges = collectProgramRanges(key, definition, siblings.program);
    if (ranges) {
      Object.assign(described.common, ranges.default);
    }
    states.push({
      objectId: objectId,
      container: container,
      key: key,
      kind: described.kind,
      constValue: described.constValue,
      ranges: ranges,
      object: {
        type: 'state',
        common: /** @type {ioBroker.StateCommon} */ (described.common),
        native: {},
      },
    });
  };

  for (const [key, value] of Object.entries(capabilities)) {
    if (isLeaf(value)) {
      add(key, null, value);
      continue;
    }
    if (!value || typeof value !== 'object' || IGNORED_CONTAINERS.has(key)) {
      continue;
    }
    for (const [subKey, subValue] of Object.entries(value)) {
      if (isLeaf(subValue)) {
        add(subKey, key, subValue);
      } else if (subValue && typeof subValue === 'object') {
        // Deeper nesting is not part of the documented schema. Report it instead
        // of guessing a command payload for it.
        skipped.push(key + '/' + subKey);
      }
    }
  }

  return { states, skipped, collisions };
}

/**
 * Build the command payload for a control state write.
 *
 * The cloud expects `{key: value}` for a top level capability and
 * `{container: {key: value}}` for a nested one. `userSelections` additionally
 * requires the currently selected program, otherwise the command is discarded.
 *
 * @param {{container: string|null, key: string, kind: string, constValue?: string}} meta
 * @param {any} value - value written to the ioBroker state
 * @param {any} [programUID] - current `userSelections.programUID`
 * @returns {any}
 */
function buildCommandPayload(meta, value, programUID) {
  let payload = value;
  if (meta.kind === 'onoff') {
    payload = value ? 'ON' : 'OFF';
  } else if (meta.kind === 'const') {
    payload = meta.constValue;
  }

  if (!meta.container) {
    return { [meta.key]: payload };
  }
  if (meta.container === 'userSelections') {
    const selections = programUID ? { programUID: programUID } : {};
    return { userSelections: { ...selections, [meta.key]: payload } };
  }
  return { [meta.container]: { [meta.key]: payload } };
}

/**
 * @param {any} value
 * @returns {boolean}
 */
function isEmptyObject(value) {
  return !!value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === 0;
}

/**
 * Turn the enum maps of a capability document into plain lists.
 *
 * The cloud writes an enum as a map whose keys are the values, with the per value
 * overrides behind them - and a plain enum has none, so every member arrives as
 * `{}`. json2iob maps every object to a channel and only leaves to states, so each
 * member became an empty channel: on one oven that is 140 objects holding nothing,
 * with the whole vocabulary buried in their object ids.
 *
 * A map whose members are all empty therefore becomes the JSON list of its keys,
 * which json2iob writes as one readable state. A map whose members do carry
 * overrides - `program.values.AUGRATIN` with its temperature range - is left alone,
 * and so is a member of such a map that happens to be empty.
 *
 * Arrays are walked as well, because the `triggers` rules carry enums too. Their
 * object ids are not derived here: json2iob names array elements by a heuristic of
 * its own, so the stale channels of an older version are found by their shape
 * instead (see `removeCollapsedValueChannels`).
 *
 * @param {any} capabilities - raw capability document
 * @returns {any} - the document with every plain enum replaced by a JSON list
 */
function collapseValueLists(capabilities) {
  if (Array.isArray(capabilities)) {
    return capabilities.map((member) => collapseValueLists(member));
  }
  if (!capabilities || typeof capabilities !== 'object') {
    return capabilities;
  }
  const entries = Object.entries(capabilities);
  if (entries.length && entries.every(([, member]) => isEmptyObject(member))) {
    return JSON.stringify(entries.map(([key]) => key));
  }
  /** @type {Record<string, any>} */
  const result = {};
  for (const [key, member] of entries) {
    result[key] = collapseValueLists(member);
  }
  return result;
}

module.exports = {
  buildCapabilityStates,
  buildCommandPayload,
  collapseValueLists,
  IGNORED_CONTAINERS,
};
