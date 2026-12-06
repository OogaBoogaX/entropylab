// Online-lock policy. This module deliberately has no DOM or other
// dependencies: the app supplies the browser state and performs the effects.
const MAINNET_WIF = /^[5KL][1-9A-HJ-NP-Za-km-z]{50,51}$/;
const MAINNET_EXTENDED_PRIVATE = /^[xyzYZ]prv[1-9A-HJ-NP-Za-km-z]{107}$/;

// An absent or unknown navigator.onLine is online. Only an explicit false is
// evidence that the browser currently reports no usable network adapter.
export const isOnline = (nav) => nav?.onLine !== false;

export const isMainnetPrivateKeyText = (text) => {
  if (typeof text !== "string") return false;
  const value = text.trim();
  const compact = value.replace(/\s/g, "");
  const whitespaceRuns = (value.match(/\s+/g) || []).length;
  return (whitespaceRuns <= 2 && MAINNET_WIF.test(compact)) || MAINNET_EXTENDED_PRIVATE.test(compact);
};

export const lockDecision = ({ online, optIn, fieldNetwork, value } = {}) => {
  if (online === false) return "allow";
  // A missing field network is mainnet (notably the Journal). Every other
  // explicit network other than mainnet is a test network.
  const mainnet = fieldNetwork == null || fieldNetwork === "" || fieldNetwork === "mainnet";
  if (mainnet) return optIn === true ? "allow" : "lock";
  if (isMainnetPrivateKeyText(value)) return optIn === true ? "allow" : "clear-key";
  return "test-note";
};

export const createOnlineLockState = () => {
  let optIn = false;
  const listeners = new Set();
  const notify = () => {
    for (const listener of [...listeners]) listener(optIn);
  };
  const setOptIn = (value) => {
    optIn = value === true;
    notify();
  };
  return {
    get optIn() { return optIn; },
    set optIn(value) { setOptIn(value); },
    getOptIn: () => optIn,
    setOptIn,
    subscribe: (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    notify,
  };
};
