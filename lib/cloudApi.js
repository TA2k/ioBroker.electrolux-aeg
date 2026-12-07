'use strict';

// What a request to the Electrolux cloud looks like: keys, headers, signatures. No I/O here,
// main.js sends the requests, so the replay tests can route them to the fixtures.

const crypto = require('node:crypto');
const strictUriEncode = require('strict-uri-encode');

/**
 * The keys the Electrolux and AEG apps ship with. `apikey` is the Gigya key, `clientId`
 * and `x-api-key` belong to the OCP API.
 */
const BRANDS = {
  electrolux: {
    apikey: '4_JZvZObbVWc1YROHF9e6y8A',
    clientId: 'ElxOneApp',
    'x-api-key': '2AMqwEV5MqVhTKrRCyYfVF8gmKrd2rAmp7cUsfky',
  },
  aeg: {
    apikey: '4_A4U-T1cdVL3JjsFffdPnUg',
    clientId: 'AEGOneApp',
    'x-api-key': 'UcGF9pmUMKUqBL6qcQvTu4K4WBmQ5KJqJXprCTdc',
  },
};

/**
 * Headers of a request to the OCP API, as the app sends them.
 *
 * The token endpoint expects a bare `Bearer` without a token, every other endpoint the
 * access token. `extra` adds or overrides headers, the user agent in particular, which
 * differs per endpoint the way the app sends it.
 *
 * @param {string} brand - key of BRANDS
 * @param {string} [accessToken] - omit for the token endpoint
 * @param {Record<string, string>} [extra]
 * @returns {Record<string, string>}
 */
function apiHeaders(brand, accessToken, extra = {}) {
  return {
    'x-api-key': BRANDS[brand]['x-api-key'],
    Authorization: accessToken ? 'Bearer ' + accessToken : 'Bearer',
    Accept: 'application/json',
    'Accept-Charset': 'UTF-8',
    'User-Agent': 'Ktor client',
    Connection: 'Keep-Alive',
    ...extra,
  };
}

/**
 * Request of the Gigya `accounts.login`, the step that checks email and password. Used by
 * the login and by the login test of the settings page.
 *
 * @param {string} gigyaUrl
 * @param {string} brand - key of BRANDS
 * @param {string} username
 * @param {string} password
 * @returns {import('axios').AxiosRequestConfig}
 */
function gigyaLoginRequest(gigyaUrl, brand, username, password) {
  return {
    method: 'post',
    maxBodyLength: Infinity,
    url: gigyaUrl + '/accounts.login',
    headers: {
      connection: 'close',
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    data: {
      apiKey: BRANDS[brand].apikey,
      format: 'json',
      httpStatusCodes: 'true',
      loginID: username,
      nonce: Date.now(),
      password: password,
      sdk: 'Android_6.2.1',
      targetEnv: 'mobile',
    },
  };
}

/**
 * Request of the OCP token endpoint, for the token exchange after the login and for a
 * refresh.
 *
 * @param {string} apiUrl
 * @param {string} brand - key of BRANDS
 * @param {Record<string, string>} params - grant type and its fields, without client_id and scope
 * @param {Record<string, string>} [extraHeaders]
 * @returns {import('axios').AxiosRequestConfig}
 */
function tokenRequest(apiUrl, brand, params, extraHeaders = {}) {
  return {
    method: 'post',
    url: apiUrl + '/one-account-authorization/api/v1/token',
    headers: apiHeaders(brand, undefined, { 'Content-Type': 'application/x-www-form-urlencoded', ...extraHeaders }),
    // Same field order as the app sends.
    data: new URLSearchParams({
      grant_type: params.grant_type,
      client_id: BRANDS[brand].clientId,
      ...params,
      scope: '',
    }).toString(),
  };
}

/**
 * Gigya request signature: HMAC-SHA1 over method, url and the sorted parameters.
 *
 * @param {string} secret - base64 session secret
 * @param {string} method
 * @param {string} url
 * @param {Record<string, any>} parameters
 * @returns {string}
 */
function createSignature(secret, method, url, parameters) {
  const parameterNames = Object.keys(parameters)
    .sort()
    .map(key => `${key}=${strictUriEncode(parameters[key])}`)
    .join('&');

  const postData = [method.toUpperCase(), strictUriEncode(url), strictUriEncode(parameterNames)].join('&');

  const key = Buffer.from(secret, 'base64');
  const payload = Buffer.from(postData, 'utf-8');
  return crypto.createHmac('sha1', key).update(payload).digest('base64');
}

/**
 * The OCP token endpoint returns snake_case fields (access_token, refresh_token, expires_in).
 * Add camelCase aliases so the rest of the adapter can keep using session.accessToken etc.
 *
 * @param {any} raw
 * @returns {any}
 */
function normalizeSession(raw) {
  if (!raw || typeof raw !== 'object') {
    return raw;
  }
  if (raw.access_token && !raw.accessToken) {
    raw.accessToken = raw.access_token;
  }
  if (raw.refresh_token && !raw.refreshToken) {
    raw.refreshToken = raw.refresh_token;
  }
  if (raw.expires_in && !raw.expiresIn) {
    raw.expiresIn = raw.expires_in;
  }
  return raw;
}

module.exports = {
  BRANDS,
  apiHeaders,
  createSignature,
  gigyaLoginRequest,
  normalizeSession,
  tokenRequest,
};
