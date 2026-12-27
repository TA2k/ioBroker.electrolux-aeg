'use strict';

const { createIdRegistry, nameMember, sanitizeObjectId, splitPath } = require('./objectIds');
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

/** Times whose `values` only mean "not set". Any other number with values is a choice. */
const TIME_CAPABILITIES = new Set(['startTime', 'stopTime']);

function isLeaf(value) {
  return !!value && typeof value === 'object' && typeof value.access === 'string' && typeof value.type === 'string';
}

function isOnOff(values) {
  const keys = Object.keys(values || {});
  return keys.length === 2 && keys.every((key) => ['ON', 'OFF'].includes(String(key).toUpperCase()));
}

/**
 * The values of a choice, without the ones the appliance marks as disabled: those are
 * described, but not taken.
 *
 * @param {any} definition - capability definition, or what a program says about it
 * @returns {string[]}
 */
function offeredValues(definition) {
  const values = definition && definition.values;
  if (!values || typeof values !== 'object' || Array.isArray(values)) {
    return [];
  }
  return Object.keys(values).filter(value => !(values[value] && values[value].disabled === true));
}

/**
 * The values to put into a choice. With every value disabled, dropping them all would turn
 * the choice into free text, so they stay.
 *
 * @param {any} definition - capability definition, or what a program says about it
 * @returns {string[]}
 */
function choiceValues(definition) {
  const offered = offeredValues(definition);
  const values = definition && definition.values;
  return offered.length || !values || typeof values !== 'object' || Array.isArray(values)
    ? offered
    : Object.keys(values);
}

/**
 * @typedef {{container: string|null, key: string, definition: any}} Member
 */

/**
 * List the capabilities of an appliance, whether a container nests them or is written
 * into their key.
 *
 * @param {any} capabilities - `/capabilities` response
 * @returns {{members: Member[], skipped: string[]}} `skipped` names what is nested too deeply
 */
function listMembers(capabilities) {
  /** @type {Member[]} */
  const members = [];
  /** @type {string[]} */
  const skipped = [];
  // `executeCommand` only needs its values, the buttons do not depend on access and type.
  const isMember = (/** @type {string} */ key, /** @type {any} */ value) => isLeaf(value) || key === 'executeCommand';

  for (const [path, value] of Object.entries(capabilities || {})) {
    const place = splitPath(path);
    if (!value || typeof value !== 'object' || (place && IGNORED_CONTAINERS.has(place.container || place.key))) {
      continue;
    }
    if (!place || (place.container && !isMember(place.key, value))) {
      skipped.push(path);
      continue;
    }
    if (isMember(place.key, value)) {
      members.push({ ...place, definition: value });
      continue;
    }
    for (const [key, definition] of Object.entries(value)) {
      if (!definition || typeof definition !== 'object') {
        continue;
      }
      if (isMember(key, definition)) {
        members.push({ container: place.key, key, definition });
      } else {
        // Deeper nesting is not part of the documented schema. Report it instead
        // of guessing a command payload for it.
        skipped.push(place.key + '/' + key);
      }
    }
  }
  return { members, skipped };
}

/**
 * @param {string[]} values
 * @returns {Record<string, string>} the map for `common.states`
 */
function toStates(values) {
  return Object.fromEntries(values.map(value => [value, value]));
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
 * @returns {{kind: string, constValue?: string, unsetValue?: string|number, common: Record<string, any>}|null}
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
  const valueKeys = choiceValues(definition);
  const name = nameMember(container, key).label;
  const readable = access !== 'write';

  // A write-only capability with a single value is a trigger, not a choice.
  if (access === 'write' && values && Object.keys(values).length === 1) {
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

  const isTime = TIME_CAPABILITIES.has(key) && NUMBER_TYPES.has(type) && readRange(definition) !== null;
  if (valueKeys.length > 0 && !isTime) {
    return {
      kind: 'plain',
      // ioBroker has no generic `level.mode`; the `level.mode.*` roles are all number
      // typed, so a writable selection stays a text state with a states map.
      common: { name: name, type: 'string', role: 'text', states: toStates(valueKeys), read: readable, write: true },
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
    // The keys of `values` are text, the cloud reports a number such as -1 as a number.
    const [unset] = valueKeys;
    const unsetValue = unset !== undefined && Number.isFinite(Number(unset)) ? Number(unset) : unset;
    return { kind: 'plain', unsetValue, common: common };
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
 * @typedef {Range | {states: Record<string, string>}} Limit - the part of `common` a program decides
 * @typedef {{selector: string, default: Limit, programs: Map<string, Limit>}} ProgramLimits - `selector` is
 *   the capability next to it that selects the program
 * @typedef {{objectId: string, container: string|null, key: string, kind: string, constValue?: string, unsetValue?: string|number, limits?: ProgramLimits, object: ioBroker.SettableStateObject}} ControlState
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
 * Every range carries a step. It is merged into the `common` already there, so a range
 * without one would leave the step of the previous program in the object.
 *
 * A program that disables the temperature still declares the one it uses; only the 0 to 0
 * of a program without any temperature says nothing.
 *
 * @param {any} definition - capability definition
 * @param {Array<[string, any]>} overrides - what every program says about the capability
 * @returns {{default: Range, programs: Map<string, Range>}|undefined}
 */
function collectProgramRanges(definition, overrides) {
  /** @type {Map<string, NonNullable<ReturnType<typeof readRange>>>} */
  const declared = new Map();
  for (const [name, override] of overrides) {
    const disabled = !!override && override.disabled === true;
    const range = readRange(disabled ? { ...override, disabled: false } : override);
    if (range && !(disabled && range.min === 0 && range.max === 0)) {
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

/** Capabilities that select a program: `program` of an oven, `programUID` of a washing machine. */
const PROGRAM_SELECTORS = ['program', 'programUID'];

/**
 * Collect what every program allows for a capability: the range of a temperature or the
 * values of a choice, such as the spin speeds of a washing program.
 *
 * @param {string|null} container
 * @param {string} key
 * @param {any} definition - capability definition
 * @param {Record<string, any>} common - described state of the capability
 * @param {Map<string, any>} siblings - definitions of the same container by name
 * @returns {ProgramLimits|undefined}
 */
function collectProgramLimits(container, key, definition, common, siblings) {
  const selector = PROGRAM_SELECTORS.find(name => siblings.has(name));
  const values = selector && siblings.get(selector).values;
  if (!selector || selector === key || !values || typeof values !== 'object') {
    return undefined;
  }
  const { fullName } = nameMember(container, key);
  /** @type {Array<[string, any]>} */
  const overrides = Object.entries(values).map(([name, program]) => [
    name,
    program && (program[fullName] || program[key]),
  ]);

  if (definition.type === 'temperature' && !common.states) {
    const ranges = collectProgramRanges(definition, overrides);
    return ranges && { selector, ...ranges };
  }
  if (!common.states) {
    return undefined;
  }
  // A program with a fixed value disables the capability and lists that one value.
  /** @type {Array<[string, Limit]>} */
  const declared = overrides
    .map(([name, override]) => /** @type {[string, string[]]} */ ([name, choiceValues(override)]))
    .filter(([, choice]) => choice.length)
    .map(([name, choice]) => [name, { states: toStates(choice) }]);
  return declared.length ? { selector, default: { states: common.states }, programs: new Map(declared) } : undefined;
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
  const { claim, collisions } = createIdRegistry();
  const { members: list, skipped } = listMembers(capabilities);

  /**
   * Definitions by container and name, in the order of the document.
   *
   * @type {Map<string|null, Map<string, any>>}
   */
  const members = new Map();
  for (const { container, key, definition } of list) {
    const siblings = members.get(container) || new Map();
    siblings.set(key, definition);
    members.set(container, siblings);
  }

  /**
   * @param {string} key
   * @param {string|null} container
   * @param {any} definition
   * @param {Map<string, any>} siblings
   */
  const add = (key, container, definition, siblings) => {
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
    const limits = collectProgramLimits(container, key, definition, described.common, siblings);
    if (limits) {
      Object.assign(described.common, limits.default);
    }
    states.push({
      objectId: objectId,
      container: container,
      key: key,
      kind: described.kind,
      constValue: described.constValue,
      unsetValue: described.unsetValue,
      limits: limits,
      object: {
        type: 'state',
        common: /** @type {ioBroker.StateCommon} */ (described.common),
        native: {},
      },
    });
  };

  for (const [container, siblings] of members) {
    for (const [key, definition] of siblings) {
      add(key, container, definition, siblings);
    }
  }

  return { states, skipped, collisions };
}

/**
 * Ids of the control states version 1.1.0 created for a capability written as a path and
 * this one does not, such as `networkInterface/startUpCommand`: they send nothing any more.
 *
 * @param {any} capabilities - `/capabilities` response
 * @param {string} controlPath - object id of the control channel
 * @param {ControlState[]} states - what is created now
 * @returns {string[]}
 */
function obsoleteControlIds(capabilities, controlPath, states) {
  const current = new Set(states.map(state => state.objectId));
  return Object.entries(capabilities || {})
    .filter(([path, value]) => path.includes('/') && isLeaf(value))
    .map(([path]) => controlPath + '.' + sanitizeObjectId(path))
    .filter(objectId => !current.has(objectId));
}

/**
 * Does a written value clear a time? Empty does, and so does a number below the range,
 * such as the -1 the cloud uses itself.
 *
 * @param {{unsetValue?: string|number, min?: number}} meta
 * @param {any} value - value written to the ioBroker state
 * @returns {boolean}
 */
function clearsTime(meta, value) {
  return meta.unsetValue !== undefined && (value === null || (meta.min !== undefined && Number(value) < meta.min));
}

/**
 * Build the command payload for a control state write.
 *
 * The cloud expects `{key: value}` for a top level capability and
 * `{container: {key: value}}` for a nested one. `userSelections` additionally
 * requires the currently selected program, otherwise the command is discarded.
 *
 * @param {{container: string|null, key: string, kind: string, constValue?: string, unsetValue?: string|number, min?: number}} meta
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
  } else if (clearsTime(meta, value)) {
    payload = meta.unsetValue;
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
  clearsTime,
  collapseValueLists,
  listMembers,
  obsoleteControlIds,
  offeredValues,
  PROGRAM_SELECTORS,
};
