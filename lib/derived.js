'use strict';

/**
 * Appliance states that mean "a program is currently in progress". `PAUSED` and
 * `DELAYED_START` count as running on purpose: a paused cycle has not finished,
 * so leaving them out would fire `cycleFinished` in the middle of a program.
 */
const RUNNING_STATES = new Set(['RUNNING', 'PAUSED', 'DELAYED_START', 'PREHEATING', 'RINSE_HOLD', 'WRINKLE_GUARD']);

/**
 * Appliance states that mean "no program in progress". Only a transition into
 * one of these fires `cycleFinished` - an unknown state never does, so a
 * vocabulary the adapter does not know yet cannot produce false triggers.
 *
 * The oven reports `READY_TO_START` both when a program runs to its end and when
 * it is aborted by hand (verified on the appliance, 2026-09-02), so the two cases
 * are indistinguishable from the payload. `cycleFinished` therefore means "stopped
 * running", not "completed successfully".
 */
const FINISHED_STATES = new Set(['END', 'ENDOFCYCLE', 'END_OF_CYCLE', 'OFF', 'IDLE', 'READY_TO_START', 'STANDBY']);

/**
 * Rewriting `finishTime` on every poll would flood history with sub-minute
 * jitter, so keep the previous value while the estimate stays this close.
 */
const FINISH_TIME_TOLERANCE_MS = 60 * 1000;

/**
 * Containers that report an `applianceState` of their own and run programs of their own.
 * A fridge reports one per compartment as well, but no compartment ever finishes.
 */
const OVEN_CAVITIES = ['upperOven', 'bottomOven'];

/**
 * @param {any} value
 * @returns {number|null} the seconds, or null for the -1 / 0 / text the cloud sends for "not set"
 */
function positiveSeconds(value) {
  const seconds = Number(value);
  return Number.isFinite(seconds) && seconds > 0 ? seconds : null;
}

/**
 * Seconds until the program ends.
 *
 * While a start is delayed `timeToEnd` is only the duration of the program. The wait is
 * in `stopTime` (seconds until the end) or `startTime` (seconds until the start),
 * whichever the appliance was programmed with; the other one is -1.
 *
 * @param {any} reported
 * @param {string} applianceState - upper case
 * @returns {number|null}
 */
function secondsToEnd(reported, applianceState) {
  const timeToEnd = positiveSeconds(reported.timeToEnd);
  if (applianceState !== 'DELAYED_START') {
    return timeToEnd;
  }
  const stopTime = positiveSeconds(reported.stopTime);
  if (stopTime !== null) {
    return stopTime;
  }
  const startTime = positiveSeconds(reported.startTime);
  return startTime !== null && timeToEnd !== null ? startTime + timeToEnd : null;
}

/**
 * A push can carry any subset of the values that make up a delayed start, and one
 * that is missing says nothing about the end of the program.
 *
 * @param {any} reported
 * @returns {boolean}
 */
function isPartialDelay(reported) {
  return [reported.timeToEnd, reported.startTime, reported.stopTime].includes(undefined);
}

/**
 * Derive the convenience states from a raw appliance payload.
 *
 * Returns `null` when the payload carries no `applianceState` - WebSocket
 * messages can be partial updates, and those must not reset the derived states.
 *
 * There is deliberately no remaining-time state here: `properties.reported.timeToEnd`
 * already carries it in seconds with role and unit, and `finishTime` is the part
 * the payload does not have - the absolute instant the program ends.
 *
 * @param {any} source - `properties.reported` of the payload, or one cavity of it
 * @param {{running?: boolean, finishTime?: number|null}} [prev] - last derived result for this appliance
 * @param {number} [now] - current time in ms, injectable for tests
 * @returns {{applianceState: string, running: boolean, remaining: number|null, finishTime: number|null, cycleFinished: boolean}|null}
 */
function deriveStatus(source, prev = {}, now = Date.now()) {
  const reported = source || {};
  if (typeof reported.applianceState !== 'string' || !reported.applianceState) {
    return null;
  }
  const applianceState = reported.applianceState.toUpperCase();
  const running = RUNNING_STATES.has(applianceState);
  const cycleFinished = prev.running === true && FINISHED_STATES.has(applianceState);

  const remaining = running ? secondsToEnd(reported, applianceState) : null;
  const previous = Number(prev.finishTime);

  let finishTime = null;
  if (remaining === null && applianceState === 'DELAYED_START' && isPartialDelay(reported)) {
    // The push does not say when the program ends; the last poll knew.
    finishTime = previous > 0 ? previous : null;
  } else if (remaining !== null) {
    const estimate = now + remaining * 1000;
    finishTime =
      Number.isFinite(previous) && previous > 0 && Math.abs(estimate - previous) < FINISH_TIME_TOLERANCE_MS
        ? previous
        : estimate;
  }

  return {
    applianceState,
    running,
    remaining,
    finishTime,
    cycleFinished,
  };
}

/**
 * Turn the `Metrics` array of a WebSocket push into the `properties.reported`
 * shape the poll delivers, so both feed the same write path.
 *
 * A metric the appliance has no value for arrives as an empty string (the food
 * probe does this while it is not inserted). Those are dropped: writing them
 * would turn a numeric state into a string one and overwrite the last real value.
 *
 * @param {any} metrics - `Payload.Appliances[].Metrics`
 * @returns {Record<string, any>}
 */
function metricsToReported(metrics) {
  /** @type {Record<string, any>} */
  const reported = {};
  if (!Array.isArray(metrics)) {
    return reported;
  }
  for (const metric of metrics) {
    if (!metric || typeof metric.Name !== 'string' || !metric.Name) {
      continue;
    }
    if (metric.Value === undefined || metric.Value === null || metric.Value === '') {
      continue;
    }
    reported[metric.Name] = metric.Value;
  }
  return reported;
}

/**
 * The convenience states below `<device>.status`, keyed by their id and by the field of
 * the `deriveStatus` result that fills them.
 *
 * @type {Record<string, ioBroker.StateCommon>}
 */
const DERIVED_STATES = {
  running: {
    name: 'A program is currently in progress',
    type: 'boolean',
    role: 'indicator.working',
    read: true,
    write: false,
    def: false,
  },
  finishTime: {
    // Milliseconds since the epoch, the unit ioBroker uses everywhere else
    // (`state.ts`, `state.lc`), so history and VIS can work with it directly.
    name: 'Estimated end of the running program',
    type: 'number',
    role: 'date.end',
    read: true,
    write: false,
  },
  cycleFinished: {
    name: 'True for the update in which a program stopped, completed or aborted',
    type: 'boolean',
    role: 'indicator',
    read: true,
    write: false,
    def: false,
  },
};

module.exports = {
  DERIVED_STATES,
  deriveStatus,
  metricsToReported,
  RUNNING_STATES,
  FINISHED_STATES,
  OVEN_CAVITIES,
};
