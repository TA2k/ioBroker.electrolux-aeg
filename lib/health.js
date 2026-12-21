'use strict';

const { LOGIN_FAILURE_HINTS } = require('./apiErrors');

// Findings for the page "Health" of admin 8.4.0 and later: the answer to its message
// `getHealth`. A finding is a condition, so the answer is built from what the adapter
// knows right now and nothing is remembered between two checks. Admin already reports a
// stopped process and `info.connection: false`; these findings say why, and name the
// appliances, which `info.connection` does not cover.

/**
 * @typedef {'brand' | 'credentials'} ConfigProblem
 * @typedef {'rejected' | 'failed' | 'unreachable' | 'incomplete' | 'sessionRejected'} LoginProblem
 * @typedef {{en: string, de: string}} Text
 * @typedef {{
 *   check: 'config' | 'login' | 'applianceOffline',
 *   severity: 'error' | 'warning',
 *   lens: 'config' | 'running' | 'devices',
 *   subject?: string,
 *   title: Text,
 *   message: Text,
 * }} HealthFinding
 */

const TITLES = {
  config: { en: 'Settings the adapter cannot start with', de: 'Einstellungen, mit denen der Adapter nicht startet' },
  login: { en: 'Login to the Electrolux/AEG cloud failed', de: 'Anmeldung an der Electrolux/AEG-Cloud fehlgeschlagen' },
  applianceOffline: { en: 'Appliances not connected to the cloud', de: 'Geräte ohne Verbindung zur Cloud' },
};

/** @type {Record<ConfigProblem, Text>} */
const CONFIG_TEXTS = {
  brand: {
    en: 'The instance settings name no known app (Electrolux or AEG). Choose one and save.',
    de: 'In den Instanzeinstellungen ist keine bekannte App (Electrolux oder AEG) gewählt. Bitte eine auswählen und speichern.',
  },
  credentials: {
    en: 'Email or password is missing in the instance settings. Enter both and save.',
    de: 'In den Instanzeinstellungen fehlt die E-Mail oder das Passwort. Bitte beides eintragen und speichern.',
  },
};

// The first three are the hints the log shows. The adapter does not retry a failed login
// and does not log in again when the cloud drops the session, so every text ends with the
// restart.
/** @type {Record<LoginProblem, {lens: HealthFinding['lens'], text: Text}>} */
const LOGIN_TEXTS = {
  rejected: {
    lens: 'config',
    text: {
      en: LOGIN_FAILURE_HINTS.rejected,
      de: 'Anmeldung abgelehnt: E-Mail oder Passwort ist falsch, oder das Konto gehört zur anderen App. E-Mail, Passwort und App (Electrolux oder AEG) in den Instanzeinstellungen prüfen, dann die Instanz neu starten.',
    },
  },
  failed: {
    lens: 'config',
    text: {
      en: LOGIN_FAILURE_HINTS.failed,
      de: 'Anmeldung vom Kontodienst aus einem anderen Grund als dem Passwort abgelehnt. Einmal in der Electrolux- oder AEG-App anmelden, dann die Instanz neu starten.',
    },
  },
  unreachable: {
    lens: 'running',
    text: {
      en: LOGIN_FAILURE_HINTS.unreachable,
      de: 'Anmeldung fehlgeschlagen: Der Kontodienst hat nicht geantwortet. Die Internetverbindung von ioBroker prüfen, dann die Instanz neu starten.',
    },
  },
  incomplete: {
    lens: 'running',
    text: {
      en: 'The account service accepted the password, but the cloud handed out no token. Restart the instance; if this repeats, the log shows the answer of the cloud.',
      de: 'Der Kontodienst hat das Passwort angenommen, aber die Cloud hat kein Token ausgegeben. Die Instanz neu starten; passiert das wieder, zeigt das Log die Antwort der Cloud.',
    },
  },
  sessionRejected: {
    lens: 'running',
    text: {
      en: 'The cloud no longer accepts the session, so no values arrive. Restart the instance to log in again.',
      de: 'Die Cloud nimmt die Sitzung nicht mehr an, es kommen keine Werte mehr. Die Instanz neu starten, um sich neu anzumelden.',
    },
  },
};

/**
 * Whether the cloud reports an appliance as offline. Only the one value the cloud is known
 * to send counts, so an unknown vocabulary does not raise a false finding.
 *
 * @param {unknown} connectionState - `connectionState` of the appliance payload
 * @returns {boolean}
 */
function isDisconnected(connectionState) {
  return typeof connectionState === 'string' && connectionState.trim().toLowerCase() === 'disconnected';
}

/**
 * Findings of this instance. A configuration problem stops the adapter before the login,
 * and a failed login before the appliance list, so at most one of the three kinds applies
 * in practice; they are still checked independently.
 *
 * Known limit: admin keeps the first 20 findings of an instance. A config and a login
 * finding come first, so only an account with more than 18 offline appliances loses some.
 *
 * @param {{
 *   configProblem?: ConfigProblem | null,
 *   loginProblem?: LoginProblem | null,
 *   appliances?: Array<{subject: string, name: string, connectionState: unknown}>,
 * }} status
 * @returns {HealthFinding[]}
 */
function healthFindings(status) {
  /** @type {HealthFinding[]} */
  const findings = [];
  if (status.configProblem && Object.hasOwn(CONFIG_TEXTS, status.configProblem)) {
    findings.push({
      check: 'config',
      severity: 'error',
      lens: 'config',
      title: TITLES.config,
      message: CONFIG_TEXTS[status.configProblem],
    });
  }
  if (status.loginProblem && Object.hasOwn(LOGIN_TEXTS, status.loginProblem)) {
    const login = LOGIN_TEXTS[status.loginProblem];
    findings.push({
      check: 'login',
      severity: 'error',
      lens: login.lens,
      title: TITLES.login,
      message: login.text,
    });
  }
  for (const appliance of status.appliances || []) {
    if (!isDisconnected(appliance.connectionState)) {
      continue;
    }
    findings.push({
      check: 'applianceOffline',
      severity: 'warning',
      lens: 'devices',
      subject: appliance.subject,
      title: TITLES.applianceOffline,
      message: {
        en: `'${appliance.name}' is not connected to the cloud: no values arrive and commands do not reach it. Check that the appliance is switched on and in the Wi-Fi.`,
        de: `'${appliance.name}' ist nicht mit der Cloud verbunden: Es kommen keine Werte, und Befehle erreichen das Gerät nicht. Prüfen, ob das Gerät eingeschaltet und im WLAN ist.`,
      },
    });
  }
  return findings;
}

module.exports = { healthFindings, isDisconnected };
