'use strict';

// One-time cleanup of object trees that older versions created and this one no longer
// writes. Each step is idempotent: it looks for the old object and does nothing when it
// is gone, so it runs on every start without a version marker.

/**
 * The halves of the cloud shadow that the payload sends as an empty object.
 *
 * `desired` and `metadataDesired` are the pending half of the shadow and were empty in
 * every payload of both endpoints, so they only ever created an empty channel. An
 * appliance that does fill them keeps its values.
 *
 * @param {any} properties - `data.properties` of an appliance payload
 * @returns {string[]}
 */
function emptyShadowKeys(properties) {
  return ['desired', 'metadataDesired'].filter(key => {
    const value = properties && properties[key];
    return value && typeof value === 'object' && !Object.keys(value).length;
  });
}

/**
 * Delete a part of the state tree that the adapter no longer writes, once.
 *
 * @param {any} adapter
 * @param {string} objectId - full id of the object to drop
 * @param {string} message - warning to log, empty for a tree that never carried a value
 */
async function removeObsoleteTree(adapter, objectId, message) {
  const oldObject = await adapter.getObjectAsync(objectId);
  if (!oldObject) {
    return;
  }
  await adapter.delObjectAsync(objectId, { recursive: true });
  if (message) {
    adapter.log.warn(message);
  }
}

/**
 * Clean up what older versions left below one appliance.
 *
 * - Older versions named the device object after the raw appliance id, which may contain
 *   characters ioBroker rejects in object ids.
 * - Up to 0.0.14 the WebSocket wrote its payload to `<device>.properties.*` while polling
 *   wrote the same values to `<device>.status.properties.*`. Both now write to `.status`.
 * - `metadata` holds one cloud timestamp per reported property, but only the device list
 *   endpoint fills it - the per appliance poll sends `"metadata": {}`. The tree was
 *   therefore refreshed once per start and then sat frozen while reading as current.
 *   ioBroker stamps every state itself, so it goes for good, here and in `applyStatus`.
 *
 * @param {any} adapter
 * @param {string} rawId - appliance id as the cloud sends it
 * @param {string} id - sanitized ioBroker device id
 * @param {any} data - appliance payload, decides whether the pending shadow half is empty
 */
async function migrateDevice(adapter, rawId, id, data) {
  if (rawId !== id && (await adapter.getObjectAsync(rawId))) {
    await adapter.delObjectAsync(rawId, { recursive: true });
    adapter.log.warn(
      'Migrated object id "' + rawId + '" to "' + id + '". Please update scripts, aliases and history settings.',
    );
  }
  await removeObsoleteTree(
    adapter,
    id + '.properties',
    'Removed the duplicated WebSocket state tree "' +
      id +
      '.properties". These values now live under "' +
      id +
      '.status". Please update scripts, aliases and history settings.',
  );
  await removeObsoleteTree(
    adapter,
    id + '.status.properties.metadata',
    'Removed the cloud metadata tree "' +
      id +
      '.status.properties.metadata". Only the device list refreshed it, so its timestamps froze after ' +
      'the first poll. Use the ioBroker timestamp of the state itself instead.',
  );
  for (const key of emptyShadowKeys(data && data.properties)) {
    await removeObsoleteTree(adapter, id + '.status.properties.' + key, '');
  }
}

/**
 * Delete the empty channels an older version created where a collapsed enum list now goes.
 *
 * json2iob turns the old channel into a state on its own - it extends the object - but the
 * members below it would stay behind as orphans under that state.
 *
 * Found by shape rather than by path: a `values` channel of the old kind holds nothing but
 * a childless channel per enum member, so no state exists anywhere below it, while a map
 * that stays a channel - a program with its temperature range - always has states
 * underneath. That test also reaches the enums inside the `triggers` arrays, whose object
 * ids json2iob makes up by a heuristic of its own (`triggers01`, a preferred key, a special
 * case for two string members), so no path computed here could name them reliably.
 *
 * @param {any} adapter
 * @param {string} id - sanitized ioBroker device id
 */
async function removeCollapsedValueChannels(adapter, id) {
  const prefix = adapter.namespace + '.' + id + '.capabilities.';
  const range = { startkey: prefix, endkey: prefix + '香' };
  const channels = await adapter.getObjectViewAsync('system', 'channel', range);
  const states = await adapter.getObjectViewAsync('system', 'state', range);
  const stateIds = ((states && states.rows) || []).map(row => row.id);
  for (const row of (channels && channels.rows) || []) {
    if (!row.id.endsWith('.values') || stateIds.some(stateId => stateId.startsWith(row.id + '.'))) {
      continue;
    }
    await adapter.delObjectAsync(row.id, { recursive: true });
  }
}

module.exports = {
  emptyShadowKeys,
  migrateDevice,
  removeCollapsedValueChannels,
  removeObsoleteTree,
};
