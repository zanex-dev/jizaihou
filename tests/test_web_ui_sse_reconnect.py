"""Deterministic browser-stream lifecycle tests with mock fetch and timers."""
from pathlib import Path
import shutil
import subprocess
import unittest


class SseReconnectTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node unavailable")
    def test_backoff_recovery_auth_and_disposal(self):
        source = Path(__file__).parents[1] / "jizaihou/bridges/ui_assets/shell.js"
        script = r'''
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
const source = await readFile(process.argv[2], 'utf8');
const timers = new Map(), events = [], notices = [];
let nextTimer = 0, calls = 0, outcome = 'network', signal, release = 0;
globalThis.setTimeout = (fn, delay) => { timers.set(++nextTimer, {fn, delay}); return nextTimer; };
globalThis.clearTimeout = id => timers.delete(id);
globalThis.fetch = async (url, options) => {
  calls++; signal = options.signal;
  assert.equal(options.headers.Authorization, 'Bearer test');
  if (outcome === 'network') throw new TypeError('network error');
  if (typeof outcome === 'number') return {ok: false, status: outcome};
  let read = 0;
  return {ok: true, body: {getReader: () => ({
    read: async () => ++read === 1 ? {value: new TextEncoder().encode('event: hello\ndata: {"ok":true}\n\n')} : {done: true},
    releaseLock: () => release++
  })}};
};
vm.runInThisContext(`const disposers = new Set(); let closed = false; const token = 'test';
const $ = () => ({set textContent(value) {}}); const report = error => {};
${source.slice(source.indexOf('function subscribeSSE('), source.indexOf('\nconst target ='))}
globalThis.sseTest = {subscribeSSE, disposers, unload: () => {closed = true; disposers.forEach(fn => fn());}};`);
const a = globalThis.sseTest;
const flush = async () => {for (let i = 0; i < 20; i++) await Promise.resolve();};
const retry = async expected => {
  assert.equal(timers.size, 1);
  const [id, timer] = timers.entries().next().value;
  assert.equal(timer.delay, expected);
  timers.delete(id); timer.fn(); await flush();
};
const stop = a.subscribeSSE('system', (payload, type) => events.push({payload, type}));
await flush();
for (const delay of [500, 1000, 2000, 4000, 5000, 5000]) await retry(delay);
outcome = 'stream'; await retry(5000);
assert(events.some(event => event.type === 'hello')); assert.equal(release, 1);
outcome = 'network'; await retry(500); await retry(1000);
stop(); stop(); assert(signal.aborted); assert.equal(timers.size, 0); assert.equal(a.disposers.size, 0);
for (const status of [401, 403]) {
  outcome = status; a.subscribeSSE('', (payload, type) => events.push({payload, type})); await flush();
  assert.equal(timers.size, 0); assert.equal(a.disposers.size, 0); assert(signal.aborted);
}
outcome = 'network';
for (let i = 0; i < 24; i++) {const off = a.subscribeSSE('', () => {}); await flush(); off();}
assert.equal(timers.size, 0); assert.equal(a.disposers.size, 0);
// Dispose while fetch is pending: a late response cannot resurrect a retry.
let resolveFetch;
globalThis.fetch = (url, options) => {signal = options.signal; return new Promise(resolve => resolveFetch = resolve);};
const off = a.subscribeSSE('', () => {}); off();
resolveFetch({ok: false, status: 503}); await flush();
assert.equal(timers.size, 0); assert.equal(a.disposers.size, 0);
globalThis.fetch = async () => {throw new TypeError('network error');};
a.subscribeSSE('', () => {}); await flush(); a.unload();
assert.equal(timers.size, 0); assert.equal(a.disposers.size, 0);
'''
        result = subprocess.run([shutil.which("node"), "--input-type=module", "-", str(source)], input=script,
                                text=True, encoding="utf-8", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
