'use strict';

const FORBIDDEN_CHARS = /[^.a-zA-Z0-9_-]+/g;
// Everything that must not reach a log the user pastes into an issue: the tokens
// themselves, and the account data Gigya answers next to them. `UID` together with
// `UIDSignature` and `signatureTimestamp` is a valid identity proof, and `profile`
// carries the mail address and the name.
const SECRET_KEYS = new Set([
  'access_token',
  'accessToken',
  'refresh_token',
  'refreshToken',
  'id_token',
  'sessionToken',
  'sessionSecret',
  'UID',
  'UIDSignature',
  'signatureTimestamp',
  'profile',
  'loginID',
  'password',
]);

function sanitizeObjectId(id) {
  return String(id).replace(FORBIDDEN_CHARS, '_');
}

/**
 * Name a capability or command that may sit inside a container of the appliance.
 *
 * @param {string|null} container - raw container name, null for the top level
 * @param {string} key - raw name inside the container
 * @returns {{fullName: string, idPart: string, label: string}}
 */
function nameMember(container, key) {
  const join = (/** @type {string} */ separator) => (container ? container + separator + key : key);
  return { fullName: join('/'), idPart: sanitizeObjectId(join('_')), label: join(' ') };
}

/**
 * @typedef {{objectId: string, name: string, existing: string}} Collision
 */

/**
 * Hand out every object id once. Two raw names can sanitize to the same id; the second
 * one is recorded as a collision, a plain repetition of the same name is not.
 *
 * @returns {{claim: (objectId: string, name: string) => boolean, collisions: Collision[]}}
 */
function createIdRegistry() {
  /** @type {Map<string, string>} */
  const seen = new Map();
  /** @type {Collision[]} */
  const collisions = [];
  return {
    collisions,
    claim(objectId, name) {
      const existing = seen.get(objectId);
      if (existing === undefined) {
        seen.set(objectId, name);
        return true;
      }
      if (existing !== name) {
        collisions.push({ objectId, name, existing });
      }
      return false;
    },
  };
}

function sanitizeJsonKeys(value) {
  if (Array.isArray(value)) {
    return value.map((entry) => sanitizeJsonKeys(entry));
  }
  if (!value || typeof value !== 'object') {
    return value;
  }
  const result = {};
  for (const [key, entry] of Object.entries(value)) {
    result[sanitizeObjectId(key).replace(/\./g, '_')] = sanitizeJsonKeys(entry);
  }
  return result;
}

function stringifyRedactedData(data) {
  return JSON.stringify(data, (key, value) => (SECRET_KEYS.has(key) ? '<redacted>' : value));
}

module.exports = {
  FORBIDDEN_CHARS,
  createIdRegistry,
  nameMember,
  sanitizeJsonKeys,
  sanitizeObjectId,
  stringifyRedactedData,
};
