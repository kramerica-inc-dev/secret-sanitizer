#!/usr/bin/env node
"use strict";
// Manage paired devices: node devices-cli.js list | revoke <id> | expire
// Uses SANITIZER_DEVICES_DB (default: ./data/devices.sqlite next to this file).
// Run as the same user as the service, so file ownership stays intact.

const path = require("path");
const { DeviceStore, MAX_IDLE } = require("./devices");

const file = process.env.SANITIZER_DEVICES_DB || path.join(__dirname, "data", "devices.sqlite");
const [cmd, arg] = process.argv.slice(2);
const fmt = (ts) => new Date(ts * 1000).toISOString().slice(0, 16).replace("T", " ");

const store = new DeviceStore(file);
try {
  if (cmd === "list") {
    const rows = store.list();
    if (!rows.length) console.log("No paired devices.");
    for (const d of rows) {
      console.log(`${String(d.id).padStart(3)}  ${d.name.padEnd(20)} paired ${fmt(d.created)}  last seen ${fmt(d.last_seen)}  by ${d.remote_user || "-"}`);
    }
  } else if (cmd === "revoke" && /^\d+$/.test(arg || "")) {
    if (!store.revoke(Number(arg))) { console.error(`Unknown device ${arg}`); process.exitCode = 1; }
    else console.log(`Device ${arg} revoked.`);
  } else if (cmd === "expire") {
    console.log(`${store.expire(MAX_IDLE)} device(s) removed after ${MAX_IDLE / 86400} days without use.`);
  } else {
    console.error("Usage: node devices-cli.js list | revoke <id> | expire");
    process.exitCode = 2;
  }
} finally {
  store.close();
}
