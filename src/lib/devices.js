// check_devices: "who is on my Wi-Fi?" Lists the devices on the home network right now.
//
// How: one tiny packet to each address of the home network makes this computer look each one up
// (the normal "who has this address?" question every device asks), then this computer's own
// address table says which ones answered. The router and each device are asked for the device's
// name. Nothing leaves the home network, nothing is logged into, and no ports are probed.
import os from "node:os";
import fs from "node:fs";
import dgram from "node:dgram";
import dns from "node:dns";

import { run } from "./run.js";
import { getInterfaces, getRoutes } from "./gather.js";
import { ouiVendor, cleanVendor, fixMac } from "./router.js";

/** The largest network that is checked in full; a bigger one gets only the 254 nearest addresses. */
const MAX_HOSTS = 510;
/** A closed, unused port: the packet only has to make this computer look the address up. */
const NUDGE_PORT = 33435;
const MDNS_PORT = 5353;

// ---------- addresses -------------------------------------------------------------------------

export const ipToInt = (ip) => ip.split(".").reduce((n, x) => n * 256 + Number(x), 0);
export const intToIp = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
const maskOf = (prefix) => (prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0);

/** The addresses to check around `address`: the whole home network, or the nearest 254 of a big one. */
export function subnetHosts(address, prefix, max = MAX_HOSTS) {
  if (!(prefix >= 8 && prefix <= 30)) return { hosts: [], partial: false, first: 0, last: 0 };
  const me = ipToInt(address);
  let net = (me & maskOf(prefix)) >>> 0;
  let size = 2 ** (32 - prefix);
  const partial = size - 2 > max;
  if (partial) {
    net = (me & maskOf(24)) >>> 0;
    size = 256;
  }
  const hosts = [];
  for (let n = net + 1; n < net + size - 1; n++) if (n !== me) hosts.push(intToIp(n));
  return { hosts, partial, first: net + 1, last: net + size - 2 };
}

// ---------- readers ---------------------------------------------------------------------------

/**
 * This computer's address table (Linux /proc/net/arp, macOS `arp -an`, Windows `arp -a`) ->
 * [{ ip, mac, iface, ifaceIp }]. Unanswered entries and group addresses are left out. Read by
 * shape, so the Windows table works in any display language.
 */
export function parseArpTable(text) {
  const rows = [];
  let sectionIp = null;
  for (const line of String(text).split(/\r?\n/)) {
    // Windows starts each network card's part with "Interface: 192.0.2.50 --- 0xc".
    const section = /(\d{1,3}(?:\.\d{1,3}){3})\s+-{2,}\s+0x[0-9a-f]+/i.exec(line);
    if (section) {
      sectionIp = section[1];
      continue;
    }
    const ip = /(?:^|[\s(])(\d{1,3}(?:\.\d{1,3}){3})(?=[\s)]|$)/.exec(line);
    const mac = /(?:^|\s)([0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})(?=\s|$)/i.exec(line);
    if (!ip || !mac) continue;
    const fixed = fixMac(mac[1]);
    if (/^(00:){5}00$/.test(fixed)) continue; // not answered
    if (parseInt(fixed.slice(0, 2), 16) & 1) continue; // broadcast and group addresses
    if (Number(ip[1].split(".")[0]) >= 224) continue;
    // Linux marks an answered entry with flag 0x2 in the third column.
    const flags = /^\S+\s+0x[0-9a-f]+\s+(0x[0-9a-f]+)\s/i.exec(line);
    if (flags && !(parseInt(flags[1], 16) & 0x2)) continue;
    let iface = null;
    const on = /\son\s+(\S+)/.exec(line); // macOS: "... on en0 ifscope [ethernet]"
    if (on) iface = on[1];
    else if (flags) iface = line.trim().split(/\s+/).pop(); // Linux: last column
    rows.push({ ip: ip[1], mac: fixed, iface, ifaceIp: iface ? null : sectionIp });
  }
  return rows;
}

/** Reads a DNS name at `off`, following pointers a limited number of times. -> { name, next } or null. */
function readName(buf, off) {
  const labels = [];
  let next = null;
  let jumps = 0;
  let total = 0;
  for (;;) {
    if (off >= buf.length) return null;
    const len = buf[off];
    if (len === 0) {
      if (next === null) next = off + 1;
      return { name: labels.join("."), next };
    }
    if ((len & 0xc0) === 0xc0) {
      if (off + 1 >= buf.length || ++jumps > 16) return null;
      if (next === null) next = off + 2;
      off = ((len & 0x3f) << 8) | buf[off + 1];
      continue;
    }
    if (len > 63 || off + 1 + len > buf.length) return null;
    total += len + 1;
    if (total > 255) return null;
    labels.push(buf.toString("latin1", off + 1, off + 1 + len));
    off += 1 + len;
  }
}

/** A question "what is the name of this address?" (reverse lookup), asking for a direct reply. */
export function encodeReverseQuery(ip, id = 0) {
  const labels = [...ip.split(".").reverse(), "in-addr", "arpa"];
  const name = Buffer.concat([...labels.map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, "latin1")])), Buffer.from([0])]);
  const head = Buffer.alloc(12);
  head.writeUInt16BE(id & 0xffff, 0);
  head.writeUInt16BE(1, 4); // one question
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(12, 0); // PTR
  tail.writeUInt16BE(0x8001, 2); // class IN, reply straight to the asker
  return Buffer.concat([head, name, tail]);
}

/** The name in the first PTR answer of a DNS reply, or null. Never throws on a broken reply. */
export function decodePtrAnswer(buf) {
  try {
    if (!Buffer.isBuffer(buf) || buf.length < 12 || buf.length > 9000) return null;
    if (!(buf.readUInt16BE(2) & 0x8000)) return null; // not a reply
    const questions = buf.readUInt16BE(4);
    const answers = buf.readUInt16BE(6);
    if (questions > 8 || answers > 32) return null;
    let off = 12;
    for (let i = 0; i < questions; i++) {
      const q = readName(buf, off);
      if (!q) return null;
      off = q.next + 4;
    }
    for (let i = 0; i < answers; i++) {
      const owner = readName(buf, off);
      if (!owner || owner.next + 10 > buf.length) return null;
      const type = buf.readUInt16BE(owner.next);
      const len = buf.readUInt16BE(owner.next + 8);
      const data = owner.next + 10;
      if (data + len > buf.length) return null;
      if (type === 12) return readName(buf, data)?.name || null;
      off = data + len;
    }
  } catch {
    /* a reply that can't be read is no answer */
  }
  return null;
}

/**
 * A device's own name, made safe to show: first part only, plain characters, at most 32 long.
 * Names come from the devices themselves, so nothing else is let through.
 */
export function cleanName(raw) {
  let s = String(raw || "").split(".")[0];
  s = s.replace(/[^A-Za-z0-9 _'-]/g, "").replace(/\s+/g, " ").trim().slice(0, 32).trim();
  if (!/[A-Za-z]/.test(s)) return null; // empty, or just the address spelled with dashes
  if (/^(ip|host|dhcp|client|unknown|localhost)[-_ ]?[\d-]*$/i.test(s)) return null;
  return s;
}

// ---------- what a device probably is ---------------------------------------------------------

const BY_NAME = [
  [/iphone/i, "an iPhone"],
  [/ipad/i, "an iPad"],
  [/macbook|imac|mac-?mini|mac-?studio|mac-?pro/i, "a Mac"],
  [/apple-?tv/i, "an Apple TV"],
  [/homepod/i, "a HomePod speaker"],
  [/watch/i, "a smart watch"],
  [/galaxy|pixel|android|oneplus|moto/i, "an Android phone or tablet"],
  [/echo|alexa/i, "an Amazon Echo speaker"],
  [/fire-?tv|firestick|kindle/i, "an Amazon Fire or Kindle device"],
  [/roku/i, "a Roku player or TV"],
  [/chromecast|google-?home|nest/i, "a Google Nest or Chromecast device"],
  [/xbox/i, "an Xbox"],
  [/playstation|^ps[345]\b/i, "a PlayStation"],
  [/nintendo|switch/i, "a Nintendo console"],
  [/^br[wn][0-9a-f]{6,}|laserjet|officejet|deskjet|envy|^npi[0-9a-f]{6}|^hp[0-9a-f]{6}|epson|canon|printer/i, "a printer"],
  [/esp[-_]?[0-9a-f]{4,}|esp32|esp8266|tasmota|shelly|wled|sonoff|kasa|tapo|plug|bulb|light/i, "a smart-home gadget (plug, bulb or switch)"],
  [/ring|wyze|blink|arlo|cam(era)?\b|doorbell/i, "a camera or doorbell"],
  [/sonos/i, "a Sonos speaker"],
  [/hue/i, "a Philips Hue bridge"],
  [/synology|diskstation|qnap|\bnas\b/i, "a network storage box"],
  [/bravia|webos|tizen|\btv\b/i, "a TV"],
  [/^desktop-|^laptop-|\bpc\b/i, "a Windows computer"],
  [/thermostat|ecobee/i, "a thermostat"],
  [/roomba|vacuum/i, "a robot vacuum"],
];

const BY_MAKER = [
  [/APPLE/, "an Apple device (iPhone, iPad, Mac, Apple TV, HomePod or Watch)"],
  [/AMAZON/, "an Amazon device (Echo, Fire TV, Kindle, Ring or eero)"],
  [/GOOGLE|NEST LABS/, "a Google device (Pixel, Nest or Chromecast)"],
  [/ESPRESSIF|TUYA|SHELLY|ALLTERCO|ITEAD|BEKEN/, "a smart-home gadget (plug, bulb, switch or sensor)"],
  [/SONOS/, "a Sonos speaker"],
  [/ROKU/, "a Roku player or TV"],
  [/NINTENDO/, "a Nintendo console"],
  [/SONY INTERACTIVE/, "a PlayStation"],
  [/MICROSOFT/, "a Microsoft device (Xbox or Surface)"],
  [/RASPBERRY PI/, "a Raspberry Pi mini computer"],
  [/BROTHER|SEIKO EPSON|LEXMARK|KYOCERA/, "a printer"],
  [/CANON/, "a Canon printer or camera"],
  [/HEWLETT PACKARD ENTERPRISE/, "a server or network equipment"],
  [/HEWLETT|HP INC/, "an HP computer or printer"],
  [/RING LLC|WYZE|ARLO|REOLINK|HIKVISION|DAHUA|AMCREST/, "a camera or doorbell"],
  [/SIGNIFY|PHILIPS LIGHTING/, "a Philips Hue bridge or light"],
  [/ECOBEE/, "a thermostat"],
  [/IROBOT/, "a robot vacuum"],
  [/VIZIO|HISENSE|\bTCL\b/, "a TV"],
  [/SAMSUNG/, "a Samsung device (phone, tablet, TV or appliance)"],
  [/LG ELECTRONICS|LG INNOTEK/, "an LG device (TV, phone or appliance)"],
  [/SYNOLOGY|QNAP/, "a network storage box"],
  [/UBIQUITI|NETGEAR|EERO|ARUBA|LINKSYS|BELKIN|D-LINK|ZYXEL|MIKROTIK|ARRIS|SAGEMCOM|TECHNICOLOR|ACTIONTEC/, "network equipment (router, Wi-Fi point or switch)"],
  [/TP-LINK/, "a TP-Link device (router, Wi-Fi extender, smart plug or camera)"],
  [/XIAOMI|HUAWEI|ONEPLUS|MOTOROLA|OPPO|VIVO/, "a phone, tablet or smart-home gadget"],
  [/TESLA/, "a Tesla car or battery"],
  [/DELL|LENOVO|ACER|MICRO-STAR|GIGA-BYTE|ASUSTEK|FRAMEWORK/, "a computer"],
  [/PROXMOX|VMWARE|PARALLELS|XENSOURCE|PCS SYSTEMTECHNIK/, "a virtual machine"],
  [/INTEL/, "a computer (its network part is made by Intel)"],
];

// Makers of network chips and Wi-Fi modules that go inside other companies' products. For these,
// the hardware address names the maker of the chip, not of the device.
const CHIP_MAKER = /^(REALTEK|CLOUD NETWORK|HON HAI|AZUREWAVE|LITE-?ON|UNIVERSAL GLOBAL SCIENTIFIC|MURATA|QUALCOMM|MEDIATEK|BROADCOM|MARVELL|ATHEROS|RALINK)/i;

export const isChipMaker = (vendor) => CHIP_MAKER.test(String(vendor || ""));

/** A careful guess at what a device is, from its name first and its maker second. Null if no idea. */
export function guessKind(name, vendor) {
  if (name) for (const [re, what] of BY_NAME) if (re.test(name)) return what;
  const v = String(vendor || "").toUpperCase();
  if (v) for (const [re, what] of BY_MAKER) if (re.test(v)) return what;
  return null;
}

// ---------- gathering -------------------------------------------------------------------------

/** This computer's IPv4 address and network size on the card that faces the router. */
export function localNet(iface, ifaces = os.networkInterfaces()) {
  const a = (ifaces[iface] || []).find((x) => (x.family === "IPv4" || x.family === 4) && !x.internal);
  if (!a) return null;
  const prefix = Number(String(a.cidr || "").split("/")[1]);
  return Number.isInteger(prefix) ? { address: a.address, prefix } : null;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Sends one byte to each address, twice, so this computer asks "who has this address?" for each. */
async function nudge(hosts, localIp) {
  const sock = dgram.createSocket("udp4");
  sock.on("error", () => {});
  try {
    await new Promise((resolve) => sock.bind(0, localIp, resolve));
    const byte = Buffer.from([0]);
    for (let round = 0; round < 2; round++) {
      for (let i = 0; i < hosts.length; i++) {
        sock.send(byte, NUDGE_PORT, hosts[i], () => {});
        if (i % 64 === 63) await sleep(20);
      }
      await sleep(round === 0 ? 600 : 900);
    }
  } catch {
    /* whatever is already in the table still counts */
  } finally {
    try {
      sock.close();
    } catch {
      /* already closed */
    }
  }
}

async function readArp() {
  if (process.platform === "linux") {
    try {
      return fs.readFileSync("/proc/net/arp", "utf8");
    } catch {
      return "";
    }
  }
  const r = await run("arp", process.platform === "win32" ? ["-a"] : ["-an"], { timeoutMs: 10000 });
  return r.stdout;
}

/** Asks the router's own name service for each address's name. -> Map(ip -> name) */
async function namesFromRouter(ips, routerIp, timeoutMs = 1500) {
  const out = new Map();
  try {
    const resolver = new dns.promises.Resolver({ timeout: timeoutMs, tries: 1 });
    resolver.setServers([routerIp]);
    await Promise.all(
      ips.map(async (ip) => {
        try {
          const names = await resolver.reverse(ip);
          if (names[0]) out.set(ip, names[0]);
        } catch {
          /* no name on record */
        }
      }),
    );
  } catch {
    /* the router does not answer name questions */
  }
  return out;
}

/** Asks each device directly for its own name (the local-name service phones, Macs and printers run). */
export function namesFromDevices(ips, { port = MDNS_PORT, timeoutMs = 1300, localIp = undefined } = {}) {
  return new Promise((resolve) => {
    const out = new Map();
    const wanted = new Set(ips);
    const sock = dgram.createSocket("udp4");
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      try {
        sock.close();
      } catch {
        /* already closed */
      }
      resolve(out);
    };
    sock.on("error", finish);
    sock.on("message", (buf, rinfo) => {
      if (!wanted.has(rinfo.address) || out.has(rinfo.address)) return;
      const name = decodePtrAnswer(buf);
      if (name) out.set(rinfo.address, name);
    });
    sock.bind(0, localIp, () => {
      ips.forEach((ip, i) => sock.send(encodeReverseQuery(ip, i + 1), port, ip, () => {}));
      setTimeout(finish, timeoutMs).unref?.();
    });
  });
}

/**
 * { found, routerIp, self, swept, partial, proxy, viaVpn, seconds,
 *   devices: [{ ip, mac, vendor, randomized, name, kind, isRouter, shared }] }
 */
export async function checkDevices(opts = {}) {
  const started = performance.now();
  let routes = opts.routes;
  if (!routes) routes = await getRoutes(getInterfaces());
  if (!routes.router) return { found: false, viaVpn: Boolean(routes.viaVpn) };
  const routerIp = routes.router.ip;
  const net4 = opts.net || localNet(routes.router.iface);
  if (!net4) return { found: false, viaVpn: Boolean(routes.viaVpn) };

  const range = subnetHosts(net4.address, net4.prefix);
  if (opts.arpText === undefined) await nudge(range.hosts, net4.address);
  const table = parseArpTable(opts.arpText ?? (await readArp()));

  const seen = new Map();
  for (const row of table) {
    if (row.iface && row.iface !== routes.router.iface) continue;
    if (row.ifaceIp && row.ifaceIp !== net4.address) continue;
    const n = ipToInt(row.ip);
    if (row.ip === net4.address || n < range.first || n > range.last) continue;
    if (!seen.has(row.ip)) seen.set(row.ip, row);
  }
  let rows = [...seen.values()];

  // A router often answers on a second address of its own; that is not another device.
  const routerMac = seen.get(routerIp)?.mac;
  const aliases = rows.filter((r) => r.mac === routerMac && r.ip !== routerIp);
  if (aliases.length && aliases.length <= 2) rows = rows.filter((r) => !aliases.includes(r));

  // A network that answers for every address (cloud and some office networks) can't be listed.
  const perMac = new Map();
  for (const r of rows) perMac.set(r.mac, (perMac.get(r.mac) || 0) + 1);
  const busiest = Math.max(0, ...perMac.values());
  const proxy = busiest >= 20 && busiest >= range.hosts.length * 0.4;

  let names = new Map();
  if (!proxy && rows.length && !opts.skipNames) {
    const ips = rows.slice(0, 256).map((r) => r.ip);
    const [fromRouter, fromDevices] = await Promise.all([
      opts.routerNames ? Promise.resolve(opts.routerNames) : namesFromRouter(ips, routerIp),
      opts.deviceNames ? Promise.resolve(opts.deviceNames) : namesFromDevices(ips, { localIp: net4.address }),
    ]);
    names = new Map([...fromRouter, ...fromDevices]); // a device's own answer wins
  }

  const devices = rows
    .map((r) => {
      const oui = ouiVendor(r.mac);
      const shared = perMac.get(r.mac) > 1;
      const name = cleanName(names.get(r.ip));
      // Several addresses behind one hardware address are behind a Wi-Fi extender: the maker
      // shown would be the extender's, not the device's.
      const vendor = shared ? null : cleanVendor(oui.vendor);
      const chip = isChipMaker(vendor);
      return {
        ip: r.ip,
        mac: r.mac,
        vendor,
        chip,
        randomized: Boolean(oui.randomized) && !shared,
        name,
        kind: guessKind(name, chip ? null : vendor),
        isRouter: r.ip === routerIp,
        shared,
      };
    })
    .sort((a, b) => Number(b.isRouter) - Number(a.isRouter) || Number(Boolean(b.name)) - Number(Boolean(a.name)) || ipToInt(a.ip) - ipToInt(b.ip));

  return {
    found: true,
    platform: process.platform,
    routerIp,
    self: net4.address,
    swept: range.hosts.length,
    partial: range.partial,
    proxy,
    viaVpn: Boolean(routes.viaVpn),
    devices,
    seconds: Math.round((performance.now() - started) / 1000),
  };
}

// ---------- report ----------------------------------------------------------------------------

function deviceLine(d, showAddresses) {
  const where = `at ${d.ip}${showAddresses ? `, hardware address ${d.mac}` : ""}`;
  const chipNote = d.chip ? `its network part is made by ${d.vendor}` : null;
  const maker = d.vendor ? ` (${chipNote || `maker: ${d.vendor}`})` : "";
  let what;
  if (d.kind) what = `probably ${d.kind}${d.kind.includes("(") ? "" : maker}`;
  else if (d.chip) what = `maker unknown (${chipNote})`;
  else if (d.vendor) what = `made by ${d.vendor}`;
  else if (d.randomized) what = "uses a private address, as phones, tablets and laptops usually do";
  else if (d.shared) what = "connected through a Wi-Fi extender or mesh point, so its maker can't be told";
  else what = "maker unknown";
  return d.name ? `- "${d.name}": ${what}, ${where}` : `- No name: ${what}, ${where}`;
}

export function renderDevices(r, { showAddresses = false } = {}) {
  const head = "Home Net Doctor: devices on your network";
  if (!r.found) {
    return `${head}\n\n${r.viaVpn ? "All traffic goes through a VPN, so the home network is hidden from this computer. Turn the VPN off and run this again." : "This computer is not connected to a home network right now, so there is nothing to list."}`;
  }
  if (r.proxy) {
    return `${head}\n\nThis network answers for every address itself, which cloud, office and some hotel networks do. The devices on it can't be told apart from here, so there is no list.`;
  }
  const router = r.devices.find((d) => d.isRouter);
  const others = r.devices.filter((d) => !d.isRouter);
  const lines = [head, ""];
  lines.push(
    others.length
      ? `I can see ${others.length} device${others.length === 1 ? "" : "s"} on your home network right now, besides this computer and the router.`
      : "I can't see any other device on your home network right now, besides this computer and the router.",
  );
  lines.push("", "Devices");
  lines.push(`- This computer, at ${r.self}`);
  lines.push(`- Your router${router?.vendor ? ` (maker: ${router.vendor})` : ""}, at ${r.routerIp}${showAddresses && router ? `, hardware address ${router.mac}` : ""}`);
  for (const d of others) lines.push(deviceLine(d, showAddresses));

  const notes = [];
  if (!others.length) {
    notes.push(
      "Seeing nothing else usually means one of three things: this is a guest network (guests are hidden from each other on purpose), the other devices are asleep, or this computer is not allowed to look." +
        (r.platform === "darwin" ? " On a Mac, check System Settings > Privacy & Security > Local Network and allow the app you are using." : ""),
    );
  }
  if (r.viaVpn) notes.push("A VPN is on. Some VPNs hide the home network, so devices may be missing from this list.");
  if (r.partial) notes.push(`This is a large network, so only the ${r.swept} addresses nearest to this computer were checked.`);
  if (others.some((d) => d.shared)) notes.push("Some devices share one hardware address. That means they connect through a Wi-Fi extender or mesh point.");
  notes.push("Devices that are asleep, switched off, on a guest network or on mobile data don't show up. Phones often sleep: run this again later to catch more.");
  notes.push("Names are the ones the devices give themselves, and makers come from the hardware address. Smart-home gadgets often show the maker of a chip inside, not the brand on the box.");
  if (!showAddresses) notes.push("Hardware (MAC) addresses are left out. Ask for them if you need one to block a device in the router.");
  lines.push("", "Good to know", ...notes.map((n) => `- ${n}`));

  lines.push("", "If you see something you don't recognise");
  [
    "Count what you own first: phones, tablets, laptops, TVs, game consoles, speakers, watches, printers, cameras, plugs and bulbs. Most \"strangers\" turn out to be one of these.",
    "Open your router's app or settings page. It lists the same devices and usually lets you pause one. Pause the mystery device and see what stops working.",
    "If it really is not yours, change the Wi-Fi password. That disconnects everything, and only the devices you sign back in can return. Use WPA2 or WPA3 security, not WEP or an open network.",
  ].forEach((s, i) => lines.push(`${i + 1}. ${s}`));
  lines.push(
    "",
    `How this was checked: ${r.swept} addresses on your home network were each sent one tiny packet, and this computer's own address table shows which ones answered. The router and the devices were asked for names. This computer contacted nothing outside your home network, logged into nothing, and probed no device further. Took ${r.seconds} s.`,
  );
  return lines.join("\n");
}
