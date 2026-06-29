/**
 * Minimal, dependency-free CIDR matching for IPv4 and IPv6.
 *
 * Used by the suspicious-IP detector's allow/deny lists. Deliberately tiny: it
 * parses an address into a bigint and compares the high `prefix` bits against a
 * parsed CIDR block. A plain IP (no `/prefix`) is treated as a host route
 * (`/32` for IPv4, `/128` for IPv6). Malformed input never throws — it simply
 * fails to match, so a typo in a deny-list entry can never crash the auth path.
 */

/** A CIDR block parsed into its network bigint, prefix length, and family. */
interface ParsedCidr {
  /** The network address as a big integer. */
  network: bigint;
  /** The prefix length in bits. */
  prefix: number;
  /** 4 for IPv4, 6 for IPv6. */
  family: 4 | 6;
}

/** Parse an IPv4 dotted-quad into a 32-bit bigint, or `null` if malformed. */
function parseIpv4(ip: string): bigint | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = (value << 8n) | BigInt(octet);
  }
  return value;
}

/**
 * Parse an IPv6 address (including `::` compression and an optional embedded
 * IPv4 tail) into a 128-bit bigint, or `null` if malformed.
 */
function parseIpv6(ip: string): bigint | null {
  // Strip a zone id (e.g. `fe80::1%eth0`).
  const zone = ip.indexOf("%");
  const bare = zone === -1 ? ip : ip.slice(0, zone);
  if (!bare.includes(":")) return null;

  const halves = bare.split("::");
  if (halves.length > 2) return null;

  const toGroups = (segment: string): string[] =>
    segment.length === 0 ? [] : segment.split(":");

  const head = toGroups(halves[0] ?? "");
  const tail = halves.length === 2 ? toGroups(halves[1] ?? "") : null;

  /** Expand a trailing embedded IPv4 (e.g. `::ffff:1.2.3.4`) into two groups. */
  const expandV4Tail = (groups: string[]): string[] | null => {
    if (groups.length === 0) return groups;
    const last = groups[groups.length - 1] ?? "";
    if (!last.includes(".")) return groups;
    const v4 = parseIpv4(last);
    if (v4 === null) return null;
    const hi = (v4 >> 16n) & 0xffffn;
    const lo = v4 & 0xffffn;
    return [...groups.slice(0, -1), hi.toString(16), lo.toString(16)];
  };

  const expandedHead = expandV4Tail(head);
  if (expandedHead === null) return null;
  const expandedTail = tail === null ? null : expandV4Tail(tail);
  if (tail !== null && expandedTail === null) return null;

  let groups: string[];
  if (tail === null) {
    if (expandedHead.length !== 8) return null;
    groups = expandedHead;
  } else {
    const fill = 8 - expandedHead.length - (expandedTail as string[]).length;
    if (fill < 0) return null;
    groups = [
      ...expandedHead,
      ...Array<string>(fill).fill("0"),
      ...(expandedTail as string[]),
    ];
  }
  if (groups.length !== 8) return null;

  let value = 0n;
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    value = (value << 16n) | BigInt(Number.parseInt(group, 16));
  }
  return value;
}

/** Parse an IP address into `{ value, family }`, or `null` if malformed. */
function parseIp(ip: string): { value: bigint; family: 4 | 6 } | null {
  const trimmed = ip.trim();
  if (trimmed.includes(":")) {
    const v6 = parseIpv6(trimmed);
    return v6 === null ? null : { value: v6, family: 6 };
  }
  const v4 = parseIpv4(trimmed);
  return v4 === null ? null : { value: v4, family: 4 };
}

/** Parse a `addr` or `addr/prefix` CIDR string, or `null` if malformed. */
function parseCidr(cidr: string): ParsedCidr | null {
  const slash = cidr.indexOf("/");
  const addr = slash === -1 ? cidr : cidr.slice(0, slash);
  const parsed = parseIp(addr);
  if (!parsed) return null;
  const maxBits = parsed.family === 4 ? 32 : 128;
  let prefix = maxBits;
  if (slash !== -1) {
    const raw = cidr.slice(slash + 1);
    if (!/^\d{1,3}$/.test(raw)) return null;
    prefix = Number(raw);
    if (prefix > maxBits) return null;
  }
  const shift = BigInt(maxBits - prefix);
  const network = prefix === 0 ? 0n : (parsed.value >> shift) << shift;
  return { network, prefix, family: parsed.family };
}

/**
 * Test whether `ip` falls within the CIDR `block`. Returns `false` for any
 * malformed input or a family mismatch (an IPv4 address never matches an IPv6
 * block, and vice-versa). Never throws.
 *
 * @example
 * ipInCidr("10.0.0.5", "10.0.0.0/8")    // true
 * ipInCidr("203.0.113.1", "10.0.0.0/8") // false
 * ipInCidr("2001:db8::1", "2001:db8::/32") // true
 */
export function ipInCidr(ip: string, block: string): boolean {
  const parsedIp = parseIp(ip);
  const parsedCidr = parseCidr(block);
  if (!parsedIp || !parsedCidr) return false;
  if (parsedIp.family !== parsedCidr.family) return false;
  const maxBits = parsedIp.family === 4 ? 32 : 128;
  const shift = BigInt(maxBits - parsedCidr.prefix);
  const masked =
    parsedCidr.prefix === 0 ? 0n : (parsedIp.value >> shift) << shift;
  return masked === parsedCidr.network;
}

/**
 * Test whether `ip` falls within ANY of the supplied CIDR `blocks`. Empty list
 * → `false`. Malformed entries are skipped.
 */
export function ipInAnyCidr(ip: string, blocks: readonly string[]): boolean {
  for (const block of blocks) {
    if (ipInCidr(ip, block)) return true;
  }
  return false;
}
