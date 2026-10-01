// Outbound HTTP to customer-controlled hosts (self-managed GitLab, Bitbucket Data
// Center, Gitea, Azure DevOps Server, webhook receivers). Addresses are validated at
// connect time, so DNS rebinding cannot redirect a request to an internal service.
import { BlockList, isIP } from "node:net";
import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { request as httpsRequest } from "node:https";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { Readable } from "node:stream";

const blocked = new BlockList();
for (const [net, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 3]] as const)
  blocked.addSubnet(net, bits, "ipv4");
for (const [net, bits] of [["::", 96], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["2001::", 32], ["2001:db8::", 32], ["2002::", 16], ["100::", 64]] as const)
  blocked.addSubnet(net, bits, "ipv6");

export function isPublicAddress(address: string): boolean {
  const fam = isIP(address);
  if (fam === 4) return !blocked.check(address, "ipv4");
  if (fam === 6) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
    if (mapped) return !blocked.check(mapped[1], "ipv4");
    return !blocked.check(address, "ipv6");
  }
  return false;
}

/** Private destinations are allowed only on self-hosted installs that opt in. */
export function privateHostsAllowed() {
  return process.env.ALLOW_PRIVATE_PROVIDER_HOSTS === "true";
}

export function safeLookup(allowPrivate: boolean) {
  return (hostname: string, options: object, cb: (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void) => {
    dnsLookup(hostname, { all: true }, (err, addresses) => {
      if (err) return cb(err, "", 4);
      const list = addresses as LookupAddress[];
      if (!list.length || (!allowPrivate && list.some((a) => !isPublicAddress(a.address))))
        return cb(Object.assign(new Error("Destination resolves to a non-public address"), { code: "EBLOCKED" }), "", 4);
      return (options as { all?: boolean }).all ? cb(null, list) : cb(null, list[0].address, list[0].family);
    });
  };
}

/**
 * Validates a customer-supplied base URL (https; credentials, odd ports and internal
 * names rejected unless private hosts are explicitly allowed). Returns the origin + path.
 */
export function validateBaseUrl(raw: string, allowPrivate = privateHostsAllowed()): URL {
  let u: URL;
  try {
    u = new URL(raw.trim().replace(/\/+$/, ""));
  } catch {
    throw new Error("Enter a valid URL.");
  }
  if (u.protocol !== "https:" && !(allowPrivate && u.protocol === "http:")) throw new Error("The URL must use https.");
  if (u.username || u.password) throw new Error("Do not put credentials in the URL.");
  if (u.search || u.hash) throw new Error("The URL must not contain a query or fragment.");
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (!allowPrivate) {
    if (isIP(host) && !isPublicAddress(host)) throw new Error("Private or local addresses are not allowed.");
    if (/^(localhost|.*\.local|.*\.internal|.*\.localhost)$/i.test(host)) throw new Error("Internal hostnames are not allowed.");
  }
  return u;
}

/**
 * fetch-compatible client with connect-time address validation. Redirects are not
 * followed automatically (callers decide). Response bodies stream.
 */
export function createSafeFetch(opts: { allowPrivate?: boolean } = {}): typeof fetch {
  const allowPrivate = opts.allowPrivate ?? privateHostsAllowed();
  return ((input: string | URL | Request, init: RequestInit = {}) =>
    new Promise<Response>((resolve, reject) => {
      const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url);
      if (url.protocol !== "https:" && !(allowPrivate && url.protocol === "http:")) return reject(new Error("Only https is allowed"));
      const headers = new Headers(init.headers);
      const body = typeof init.body === "string" ? init.body : init.body ? undefined : undefined;
      if (body !== undefined) headers.set("content-length", String(Buffer.byteLength(body)));
      const req = (url.protocol === "https:" ? httpsRequest : httpRequest)(
        url,
        { method: init.method ?? "GET", headers: Object.fromEntries(headers.entries()), lookup: safeLookup(allowPrivate) as never, timeout: 30_000 },
        (res: IncomingMessage) => {
          const resHeaders = new Headers();
          for (const [k, v] of Object.entries(res.headers)) if (v !== undefined) resHeaders.set(k, Array.isArray(v) ? v.join(", ") : String(v));
          const status = res.statusCode ?? 0;
          const nullBody = status === 204 || status === 304 || (init.method ?? "GET") === "HEAD";
          if (nullBody) res.resume();
          resolve(new Response(nullBody ? null : (Readable.toWeb(res) as ReadableStream), { status, headers: resHeaders }));
        },
      );
      const signal = init.signal;
      const abort = () => req.destroy(signal?.reason instanceof Error ? signal.reason : new Error("aborted"));
      if (signal) {
        if (signal.aborted) return abort();
        signal.addEventListener("abort", abort, { once: true });
      }
      req.on("timeout", () => req.destroy(new Error("timeout")));
      req.on("error", reject);
      req.end(body);
    })) as typeof fetch;
}
