'use strict';

const { expect } = require('chai');
const { apiHeaders, createSignature, gigyaLoginRequest, normalizeSession, tokenRequest } = require('./cloudApi');

describe('cloudApi', () => {
  describe('createSignature', () => {
    it('signs method, url and the sorted, encoded parameters', () => {
      // Value of the implementation the adapter shipped with up to 1.0.0; Gigya rejects
      // the getJWT request when a single byte of it changes.
      const secret = Buffer.from('secret').toString('base64');
      const signature = createSignature(secret, 'post', 'https://accounts.eu1.gigya.com/accounts.getJWT', {
        b: 'x y',
        a: 'ä/1',
        nonce: 1,
      });
      expect(signature).to.equal('wH2LqNLICMT7SlZvFP15fV6YgCE=');
    });

    it('does not depend on the order the parameters are given in', () => {
      const secret = Buffer.from('secret').toString('base64');
      const url = 'https://accounts.eu1.gigya.com/accounts.getJWT';
      expect(createSignature(secret, 'POST', url, { a: '1', b: '2' })).to.equal(
        createSignature(secret, 'POST', url, { b: '2', a: '1' }),
      );
    });
  });

  describe('apiHeaders', () => {
    it('sends the access token and the key of the brand', () => {
      const headers = apiHeaders('aeg', 'token');
      expect(headers.Authorization).to.equal('Bearer token');
      expect(headers['x-api-key']).to.equal('UcGF9pmUMKUqBL6qcQvTu4K4WBmQ5KJqJXprCTdc');
      expect(headers['User-Agent']).to.equal('Ktor client');
    });

    it('sends a bare Bearer without a token, never "Bearer undefined"', () => {
      expect(apiHeaders('electrolux').Authorization).to.equal('Bearer');
      expect(apiHeaders('electrolux', '').Authorization).to.equal('Bearer');
    });

    it('lets an endpoint override the user agent', () => {
      const headers = apiHeaders('aeg', 'token', { 'User-Agent': 'Electrolux/3.2 android/9' });
      expect(headers['User-Agent']).to.equal('Electrolux/3.2 android/9');
    });
  });

  describe('tokenRequest', () => {
    it('sends the fields in the order of the app, with client id and empty scope', () => {
      const request = tokenRequest('https://api', 'aeg', { grant_type: 'refresh_token', refresh_token: 'r t' });
      expect(request.url).to.equal('https://api/one-account-authorization/api/v1/token');
      expect(request.data).to.equal('grant_type=refresh_token&client_id=AEGOneApp&refresh_token=r+t&scope=');
      expect(request.headers && request.headers.Authorization).to.equal('Bearer');
    });
  });

  describe('gigyaLoginRequest', () => {
    it('carries the Gigya key of the chosen brand', () => {
      const request = gigyaLoginRequest('https://gigya', 'electrolux', 'u', 'p');
      expect(request.url).to.equal('https://gigya/accounts.login');
      expect(request.data.apiKey).to.equal('4_JZvZObbVWc1YROHF9e6y8A');
      expect(request.data.loginID).to.equal('u');
    });
  });

  describe('normalizeSession', () => {
    it('adds camelCase aliases to the snake_case token answer', () => {
      const session = normalizeSession({ access_token: 'a', refresh_token: 'r', expires_in: 3600 });
      expect(session).to.include({ accessToken: 'a', refreshToken: 'r', expiresIn: 3600 });
    });

    it('keeps camelCase fields that are already there', () => {
      expect(normalizeSession({ access_token: 'old', accessToken: 'new' }).accessToken).to.equal('new');
    });

    it('passes anything that is not an object through', () => {
      expect(normalizeSession(null)).to.equal(null);
      expect(normalizeSession('x')).to.equal('x');
    });
  });
});
