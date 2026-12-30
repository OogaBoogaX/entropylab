// Do not relay arbitrary worker messages, error objects or secret fields.
const exact = (data, count) => data && typeof data === "object" &&
  !Array.isArray(data) && Object.keys(data).length === count;

export function frameEvent({ data, source, origin }, current) {
  if (!current || source !== current || origin !== "null") return null;
  if (exact(data, 1) && ["ready", "clear", "reset", "retired"].includes(data.type)) return data;
  if (!exact(data, 2)) return null;
  if (data.type === "size" && Number.isInteger(data.height) && data.height > 0 && data.height <= 4096) return data;
  if (data.type === "node" && typeof data.pubkey === "string" && /^0[23][0-9a-f]{64}$/.test(data.pubkey)) return data;
  return null;
}

export function retireEvent({ data, source }, current) {
  if (!current || source !== current || !exact(data, 1) || data.type !== "retire") return false;
  return true;
}

export function settingsEvent({ data, source }, current) {
  if (!current || source !== current || !exact(data, 5) || data.type !== "settings") return null;
  if (!["dark", "light"].includes(data.theme) || !["mainnet", "testnet", "regtest", "signet"].includes(data.network)) return null;
  if (typeof data.lang !== "string" || !/^[a-zA-Z-]{2,32}$/.test(data.lang)) return null;
  if (!Array.isArray(data.labels) || data.labels.length !== 8 || Object.keys(data.labels).length !== 8 ||
      !Array.from(data.labels).every(label => typeof label === "string" && label.length <= 1024)) return null;
  return data;
}
