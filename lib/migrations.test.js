'use strict';

const { expect } = require('chai');
const { emptyShadowKeys, migrateDevice } = require('./migrations');

/**
 * Just enough adapter for migrateDevice: objects by id, recursive delete, a log.
 *
 * @param {string[]} ids - objects that exist before the migration
 */
function fakeAdapter(ids) {
  const objects = new Set(ids);
  /** @type {string[]} */
  const warnings = [];
  return {
    objects,
    warnings,
    log: { warn: (/** @type {string} */ message) => warnings.push(message) },
    getObjectAsync: async (/** @type {string} */ id) => (objects.has(id) ? { _id: id } : null),
    delObjectAsync: async (/** @type {string} */ id) => {
      for (const existing of [...objects]) {
        if (existing === id || existing.startsWith(id + '.')) {
          objects.delete(existing);
        }
      }
    },
  };
}

describe('migrations', () => {
  describe('emptyShadowKeys', () => {
    it('names the pending shadow halves that arrive empty', () => {
      expect(emptyShadowKeys({ desired: {}, metadataDesired: {}, reported: {} })).to.deep.equal([
        'desired',
        'metadataDesired',
      ]);
    });

    it('keeps a filled half and ignores missing or non-object values', () => {
      expect(emptyShadowKeys({ desired: { a: 1 }, metadataDesired: 'x' })).to.deep.equal([]);
      expect(emptyShadowKeys({})).to.deep.equal([]);
      expect(emptyShadowKeys(undefined)).to.deep.equal([]);
      expect(emptyShadowKeys(null)).to.deep.equal([]);
    });
  });

  describe('migrateDevice', () => {
    it('moves a device that still lives under its raw id', async () => {
      const adapter = fakeAdapter(['a:b', 'a:b.status.x']);
      await migrateDevice(adapter, 'a:b', 'a_b', {});
      expect([...adapter.objects]).to.deep.equal([]);
      expect(adapter.warnings.join(' ')).to.contain('Migrated object id "a:b" to "a_b"');
    });

    it('leaves a device alone whose raw id is already a valid object id', async () => {
      const adapter = fakeAdapter(['ab', 'ab.status.x']);
      await migrateDevice(adapter, 'ab', 'ab', {});
      expect([...adapter.objects]).to.deep.equal(['ab', 'ab.status.x']);
      expect(adapter.warnings).to.deep.equal([]);
    });

    it('drops the duplicated WebSocket tree and the frozen metadata, with a warning each', async () => {
      const adapter = fakeAdapter([
        'ab.properties',
        'ab.properties.reported.x',
        'ab.status.properties.metadata',
        'ab.status.properties.reported.x',
      ]);
      await migrateDevice(adapter, 'ab', 'ab', {});
      expect([...adapter.objects]).to.deep.equal(['ab.status.properties.reported.x']);
      expect(adapter.warnings).to.have.length(2);
    });

    it('drops an empty pending half silently and keeps a filled one', async () => {
      const adapter = fakeAdapter(['ab.status.properties.desired', 'ab.status.properties.metadataDesired']);
      await migrateDevice(adapter, 'ab', 'ab', { properties: { desired: {}, metadataDesired: { a: 1 } } });
      expect([...adapter.objects]).to.deep.equal(['ab.status.properties.metadataDesired']);
      expect(adapter.warnings).to.deep.equal([]);
    });

    it('runs without a payload', async () => {
      const adapter = fakeAdapter([]);
      await migrateDevice(adapter, 'ab', 'ab', undefined);
      expect(adapter.warnings).to.deep.equal([]);
    });
  });
});
