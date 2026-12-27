'use strict';

const { expect } = require('chai');
const { buildCapabilityStates, buildCommandPayload, collapseValueLists, obsoleteControlIds } = require('./capabilities');

const PATH = 'device.control';

function build(capabilities) {
  return buildCapabilityStates(capabilities, PATH);
}

function byId(result, objectId) {
  return result.states.find((state) => state.objectId === objectId);
}

describe('lib/capabilities', () => {
  describe('buildCapabilityStates', () => {
    it('survives a missing or malformed capabilities response', () => {
      expect(build(undefined).states).to.deep.equal([]);
      expect(build(null).states).to.deep.equal([]);
      expect(build('nope').states).to.deep.equal([]);
      expect(build({}).states).to.deep.equal([]);
    });

    it('ignores read-only, constant and alert capabilities', () => {
      const result = build({
        applianceState: { access: 'read', type: 'string', values: { OFF: {}, RUNNING: {} } },
        model: { access: 'constant', type: 'string' },
        alerts: { access: 'read', type: 'alert' },
      });
      expect(result.states).to.deep.equal([]);
    });

    it('ignores executeCommand, which is handled as remote buttons', () => {
      const result = build({
        executeCommand: { access: 'readwrite', type: 'string', values: { START: {}, STOPRESET: {} } },
      });
      expect(result.states).to.deep.equal([]);
    });

    it('turns a values map into a string state with common.states', () => {
      const result = build({
        endOfCycleSound: { access: 'readwrite', type: 'string', values: { NO_SOUND: {}, SHORT_SOUND: {} } },
      });
      const state = byId(result, 'device.control.endOfCycleSound');
      expect(state.kind).to.equal('plain');
      expect(state.container).to.equal(null);
      expect(state.object.common.type).to.equal('string');
      expect(state.object.common.role).to.equal('text');
      expect(state.object.common.states).to.deep.equal({ NO_SOUND: 'NO_SOUND', SHORT_SOUND: 'SHORT_SOUND' });
      expect(state.object.common.write).to.equal(true);
    });

    it('turns an ON/OFF values map into a switch', () => {
      const result = build({ fastMode: { access: 'readwrite', type: 'string', values: { ON: {}, OFF: {} } } });
      const state = byId(result, 'device.control.fastMode');
      expect(state.kind).to.equal('onoff');
      expect(state.object.common.type).to.equal('boolean');
      expect(state.object.common.role).to.equal('switch');
    });

    it('maps numbers and temperatures with their range', () => {
      const result = build({
        targetTemperatureC: { access: 'readwrite', type: 'temperature', min: 30, max: 250, step: 5 },
        targetMicrowavePower: { access: 'readwrite', type: 'int', min: 0, max: 1000 },
      });
      const temperature = byId(result, 'device.control.targetTemperatureC');
      expect(temperature.object.common.type).to.equal('number');
      expect(temperature.object.common.role).to.equal('level.temperature');
      expect(temperature.object.common.unit).to.equal('°C');
      expect(temperature.object.common.min).to.equal(30);
      expect(temperature.object.common.max).to.equal(250);
      expect(temperature.object.common.step).to.equal(5);

      const power = byId(result, 'device.control.targetMicrowavePower');
      expect(power.object.common.role).to.equal('level');
      expect(power.object.common.unit).to.equal(undefined);
    });

    it('labels a Fahrenheit temperature as such', () => {
      const result = build({
        targetTemperatureF: { access: 'readwrite', type: 'temperature' },
        upperOven: { targetFoodProbeTemperatureF: { access: 'readwrite', type: 'temperature' } },
      });
      expect(byId(result, 'device.control.targetTemperatureF').object.common.unit).to.equal('°F');
      expect(byId(result, 'device.control.upperOven_targetFoodProbeTemperatureF').object.common.unit).to.equal('°F');
    });

    it('leaves out a step no slider can use', () => {
      for (const step of [0, -1, null, NaN, '5']) {
        const { states } = build({ level: { access: 'readwrite', type: 'number', min: 1, max: 1, step } });
        expect(states[0].object.common, String(step)).to.not.have.property('step');
      }
    });

    describe('temperature range per program', () => {
      const oven = (values) => ({
        program: { access: 'readwrite', type: 'string', values: values },
        targetTemperatureC: { access: 'readwrite', type: 'temperature' },
      });
      const PROGRAMS = {
        PIZZA: { targetTemperatureC: { min: 80, max: 300, step: 5 } },
        DEFROST: { targetTemperatureC: { min: 30, max: 30, step: 0 } },
        CLEANING: { targetTemperatureC: { disabled: true, min: 0, max: 0, step: 0 } },
        KEEP_WARM: { targetTemperatureC: { disabled: true, min: 40, max: 40, step: 0 } },
        LIGHT: {},
      };

      it('starts with the widest range and keeps the range of every program', () => {
        const state = byId(build(oven(PROGRAMS)), 'device.control.targetTemperatureC');
        expect(state.object.common).to.include({ min: 30, max: 300, step: 5 });
        expect(state.limits.default).to.deep.equal({ min: 30, max: 300, step: 5 });
        expect(state.limits.programs.get('PIZZA')).to.deep.equal({ min: 80, max: 300, step: 5 });
        // A step of 0 marks a fixed temperature and is no usable step, the one of the oven is.
        expect(state.limits.programs.get('DEFROST')).to.deep.equal({ min: 30, max: 30, step: 5 });
        // A program that fixes the temperature disables it; 0 to 0 stands for none at all.
        expect(state.limits.programs.get('KEEP_WARM')).to.deep.equal({ min: 40, max: 40, step: 5 });
        expect(state.limits.programs.has('CLEANING')).to.equal(false);
        expect(state.limits.programs.has('LIGHT')).to.equal(false);
      });

      it('reads the programs of the own cavity and keeps the declared range as default', () => {
        const cavity = oven({ PIZZA: PROGRAMS.PIZZA });
        cavity.targetTemperatureC = { ...cavity.targetTemperatureC, min: 20, max: 320, step: 1 };
        const state = byId(build({ upperOven: cavity }), 'device.control.upperOven_targetTemperatureC');
        expect(state.limits.default).to.deep.equal({ min: 20, max: 320, step: 1 });
        expect(state.limits.programs.get('PIZZA').min).to.equal(80);
      });

      it('has no ranges when the programs carry none or an unusable one', () => {
        for (const values of [undefined, null, {}, { A: null }, { A: { targetTemperatureC: { min: 'x', max: 5 } } }, { A: { targetTemperatureC: { min: 9, max: 5 } } }]) {
          const state = byId(build(oven(values)), 'device.control.targetTemperatureC');
          expect(state.limits, JSON.stringify(values)).to.equal(undefined);
          expect(state.object.common).to.not.have.property('min');
        }
      });
    });

    it('turns a write-only single value capability into a button', () => {
      const result = build({ airFilterStateReset: { access: 'write', type: 'string', values: { RESET: {} } } });
      const state = byId(result, 'device.control.airFilterStateReset');
      expect(state.kind).to.equal('const');
      expect(state.constValue).to.equal('RESET');
      expect(state.object.common.role).to.equal('button');
      expect(state.object.common.read).to.equal(false);
    });

    it('flattens one level of containers into container_key ids', () => {
      const result = build({
        userSelections: {
          analogTemperature: { access: 'readwrite', type: 'string', values: { '30_CELSIUS': {}, '40_CELSIUS': {} } },
        },
      });
      const state = byId(result, 'device.control.userSelections_analogTemperature');
      expect(state.container).to.equal('userSelections');
      expect(state.key).to.equal('analogTemperature');
    });

    it('reads a container written into the key', () => {
      const result = build({
        userSelections: { access: 'readwrite', type: 'complex' },
        'userSelections/analogTemperature': { access: 'readwrite', type: 'string', values: { '30_CELSIUS': {} } },
      });
      expect(result.states).to.have.lengthOf(1);
      expect(result.states[0]).to.include({
        objectId: 'device.control.userSelections_analogTemperature',
        container: 'userSelections',
        key: 'analogTemperature',
      });
    });

    it('skips a path it cannot build a payload for', () => {
      const leaf = { access: 'readwrite', type: 'boolean' };
      const result = build({ 'a/b/c': leaf, '/b': leaf, 'a/': leaf, '/': leaf, 'a/group': { member: leaf } });
      expect(result.states).to.deep.equal([]);
      expect(result.skipped).to.deep.equal(['a/b/c', '/b', 'a/', '/', 'a/group']);
    });

    it('keeps the network interface and executeCommand out when they are written as a path', () => {
      const command = { access: 'write', type: 'string', values: { UNINSTALL: {} } };
      const result = build({ 'networkInterface/startUpCommand': command, 'upperOven/executeCommand': command });
      expect(result.states).to.deep.equal([]);
    });

    it('prefers the range of a number over the values that mean "not set"', () => {
      for (const [unset, sent] of /** @type {Array<[string, any]>} */ ([['-1', -1], ['INVALID_OR_NOT_SET_TIME', 'INVALID_OR_NOT_SET_TIME']])) {
        const definition = { access: 'readwrite', type: 'number', min: 0, max: 86400, step: 3600, values: { [unset]: {} } };
        const [state] = build({ stopTime: definition }).states;
        expect(state.object.common).to.include({ type: 'number', min: 0, max: 86400, step: 3600, unit: 's' });
        expect(state.object.common).to.not.have.property('states');
        expect(state.unsetValue).to.equal(sent);
        const meta = { container: null, key: 'stopTime', kind: 'plain', unsetValue: state.unsetValue, min: 0 };
        for (const cleared of [null, -1, '-1']) {
          expect(buildCommandPayload(meta, cleared), String(cleared)).to.deep.equal({ stopTime: sent });
        }
        for (const time of [0, 3600, '3600']) {
          expect(buildCommandPayload(meta, time), String(time)).to.deep.equal({ stopTime: time });
        }
      }
    });

    it('keeps any other number with values a choice, whatever its range', () => {
      const definition = { access: 'readwrite', type: 'number', min: 1, max: 5, values: { AUTO: {}, 1: {} } };
      const [state] = build({ fanSpeed: definition }).states;
      expect(state.object.common).to.deep.include({ type: 'string', states: { AUTO: 'AUTO', 1: '1' } });
    });

    it('keeps a write-only choice a choice when only one value is left', () => {
      const definition = { access: 'write', type: 'string', values: { A: {}, B: { disabled: true } } };
      const [state] = build({ mode: definition }).states;
      expect(state.kind).to.equal('plain');
      expect(state.object.common.states).to.deep.equal({ A: 'A' });
    });

    it('names the states of an older version for paths that get none any more', () => {
      const command = { access: 'write', type: 'string', values: { UNINSTALL: {} } };
      const capabilities = {
        'networkInterface/startUpCommand': command,
        'upperOven/executeCommand': command,
        'a/b/c': command,
        'userSelections/reset': command,
        networkInterface: { startUpCommand: command },
        broken: null,
        'broken/path': null,
      };
      const { states } = build(capabilities);
      expect(obsoleteControlIds(capabilities, 'device.control', states)).to.deep.equal([
        'device.control.networkInterface_startUpCommand',
        'device.control.upperOven_executeCommand',
        'device.control.a_b_c',
      ]);
      expect(obsoleteControlIds(null, 'device.control', [])).to.deep.equal([]);
    });

    it('keeps the choice of a number without a usable range', () => {
      for (const range of [{}, { min: 0 }, { min: 'x', max: 5 }, { min: 9, max: 5 }]) {
        const [state] = build({ memoryId: { access: 'readwrite', type: 'number', values: { 10: {}, 20: {} }, ...range } }).states;
        expect(state.object.common.states, JSON.stringify(range)).to.deep.equal({ 10: '10', 20: '20' });
      }
    });

    it('leaves out values the appliance marks as disabled', () => {
      const choice = (values) => build({ mode: { access: 'readwrite', type: 'string', values } }).states[0].object.common.states;
      expect(choice({ AUTO: {}, HIDDEN: { disabled: true }, DRY: { disabled: false }, COOL: null })).to.deep.equal({
        AUTO: 'AUTO',
        DRY: 'DRY',
        COOL: 'COOL',
      });
      // With every value disabled the capability would lose its choice and take any text.
      expect(choice({ A: { disabled: true }, B: { disabled: true } })).to.deep.equal({ A: 'A', B: 'B' });
    });

    describe('choice per program', () => {
      const washer = (values) => ({
        'userSelections/programUID': { access: 'readwrite', type: 'string', values },
        'userSelections/analogSpinSpeed': { access: 'readwrite', type: 'string', values: { '800_RPM': {}, '1400_RPM': {} } },
      });
      const limits = (values) => byId(build(washer(values)), 'device.control.userSelections_analogSpinSpeed').limits;

      it('keeps the values of every program and the full list as default', () => {
        const result = limits({
          COTTON: {},
          WOOL: { 'userSelections/analogSpinSpeed': { values: { '800_RPM': {}, DISABLED: { disabled: true } } } },
        });
        expect(result.selector).to.equal('programUID');
        expect(result.default).to.deep.equal({ states: { '800_RPM': '800_RPM', '1400_RPM': '1400_RPM' } });
        expect([...result.programs]).to.deep.equal([['WOOL', { states: { '800_RPM': '800_RPM' } }]]);
      });

      it('has none when the programs carry no usable list', () => {
        for (const override of [null, 'x', {}, { values: null }, { values: {} }, { values: ['800_RPM'] }]) {
          const result = limits({ WOOL: { 'userSelections/analogSpinSpeed': override } });
          expect(result, JSON.stringify(override)).to.equal(undefined);
        }
      });

      it('does not fall back to the full list for a program with only disabled values', () => {
        const result = limits({ WOOL: { 'userSelections/analogSpinSpeed': { values: { A: { disabled: true } } } } });
        expect(result.programs.get('WOOL')).to.deep.equal({ states: { A: 'A' } });
      });
    });

    it('sanitizes ids and reports collisions instead of overwriting', () => {
      const result = build({
        'a:b': { access: 'readwrite', type: 'boolean' },
        a_b: { access: 'readwrite', type: 'boolean' },
      });
      expect(result.states).to.have.lengthOf(1);
      expect(result.collisions).to.have.lengthOf(1);
      expect(result.collisions[0].objectId).to.equal('device.control.a_b');
    });

    it('never turns the network interface commands into control states', () => {
      const result = build({
        networkInterface: {
          command: { access: 'write', type: 'string', values: { START: {}, USER_AUTHORIZE: {} } },
          startUpCommand: { access: 'write', type: 'string', values: { UNINSTALL: {} } },
        },
      });
      expect(result.states).to.deep.equal([]);
    });

    it('reports nesting deeper than one container instead of guessing', () => {
      const result = build({ outer: { inner: { deep: { access: 'readwrite', type: 'boolean' } } } });
      expect(result.states).to.deep.equal([]);
      expect(result.skipped).to.deep.equal(['outer/inner']);
    });
  });

  describe('buildCommandPayload', () => {
    it('builds a flat payload for a top level capability', () => {
      expect(buildCommandPayload({ container: null, key: 'waterHardness', kind: 'plain' }, 'HIGH')).to.deep.equal({
        waterHardness: 'HIGH',
      });
    });

    it('nests the payload for a container capability', () => {
      const meta = { container: 'fCMiscellaneousState', key: 'tankAReserve', kind: 'plain' };
      expect(buildCommandPayload(meta, 5)).to.deep.equal({ fCMiscellaneousState: { tankAReserve: 5 } });
    });

    it('always sends programUID along with a userSelections change', () => {
      const meta = { container: 'userSelections', key: 'analogTemperature', kind: 'plain' };
      expect(buildCommandPayload(meta, '40_CELSIUS', 'COTTON')).to.deep.equal({
        userSelections: { programUID: 'COTTON', analogTemperature: '40_CELSIUS' },
      });
    });

    it('omits programUID when it is unknown', () => {
      const meta = { container: 'userSelections', key: 'analogTemperature', kind: 'plain' };
      expect(buildCommandPayload(meta, '40_CELSIUS', null)).to.deep.equal({
        userSelections: { analogTemperature: '40_CELSIUS' },
      });
    });

    it('translates a switch into ON / OFF', () => {
      const meta = { container: null, key: 'fastMode', kind: 'onoff' };
      expect(buildCommandPayload(meta, true)).to.deep.equal({ fastMode: 'ON' });
      expect(buildCommandPayload(meta, false)).to.deep.equal({ fastMode: 'OFF' });
    });

    it('sends the fixed value for a button', () => {
      const meta = { container: null, key: 'airFilterStateReset', kind: 'const', constValue: 'RESET' };
      expect(buildCommandPayload(meta, true)).to.deep.equal({ airFilterStateReset: 'RESET' });
    });
  });
});

describe('collapseValueLists', () => {
  it('turns a map of empty members into the JSON list of its keys', () => {
    const document = collapseValueLists({ doorState: { access: 'read', type: 'string', values: { CLOSED: {}, OPEN: {} } } });
    expect(document.doorState.values).to.equal('["CLOSED","OPEN"]');
  });

  it('leaves a map whose members carry overrides alone', () => {
    const capabilities = {
      program: { access: 'readwrite', type: 'string', values: { PIZZA: { targetTemperatureC: { max: 300 } } } },
    };
    expect(collapseValueLists(capabilities).program.values.PIZZA.targetTemperatureC).to.deep.equal({ max: 300 });
  });

  it('collapses the enums nested inside a program option', () => {
    const capabilities = {
      program: { values: { PIZZA: { foodProbeSupported: { access: 'readwrite', values: { NO: {}, YES: {} } } } } },
    };
    const document = collapseValueLists(capabilities);
    expect(document.program.values.PIZZA.foodProbeSupported.values).to.equal('["NO","YES"]');
  });

  it('collapses the enums inside an array of trigger rules', () => {
    const capabilities = {
      applianceState: {
        triggers: [
          { action: { executeCommand: { access: 'write', values: { START: {} } } }, condition: { operator: 'eq' } },
        ],
      },
    };
    const document = collapseValueLists(capabilities);
    expect(document.applianceState.triggers[0].action.executeCommand.values).to.equal('["START"]');
    expect(document.applianceState.triggers[0].condition).to.deep.equal({ operator: 'eq' });
  });

  it('survives a missing or malformed capability document', () => {
    expect(collapseValueLists(undefined)).to.equal(undefined);
    expect(collapseValueLists('nope')).to.equal('nope');
    expect(collapseValueLists({})).to.deep.equal({});
  });
});
