// [REQ-OP-001, INV-002, NFR-SEC-001] Exercise the served dashboard script with
// deterministic fetch, DOM and timers. All enrollment fixtures are synthetic.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '../src/observability/dashboard.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const token = 'ab'.repeat(32);
const nextToken = 'cd'.repeat(32);
const pin = '123456';
const marker = 'sensitive-transport-fixture';

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

function dashboard() {
  const controls = new Map();
  const replies = [];
  const requests = [];
  const warnings = [];
  const timers = new Map();
  let timerId = 0;
  let now = 1_800_000_000_000;

  function element(id) {
    if (!controls.has(id)) {
      controls.set(id, {
        textContent: '', value: '', src: '', style: {}, hidden: false, disabled: false,
        get innerText() { return this.textContent; },
        set innerText(value) { this.textContent = value; },
        removeAttribute(name) { delete this[name]; }
      });
    }
    return controls.get(id);
  }

  function setTimer(callback, delay, interval = 0) {
    const id = ++timerId;
    timers.set(id, { callback, due: now + delay, interval });
    return id;
  }

  function advance(ms) {
    const end = now + ms;
    for (;;) {
      const next = [...timers.entries()].sort((a, b) => a[1].due - b[1].due)[0];
      if (!next || next[1].due > end) break;
      const [id, timer] = next;
      now = timer.due;
      if (timer.interval) timer.due += timer.interval;
      else timers.delete(id);
      timer.callback();
    }
    now = end;
  }

  const context = vm.createContext({
    AbortController,
    Date: { now: () => now },
    document: { getElementById: element },
    console: { error: (...args) => warnings.push(args.join(' ')), warn: (...args) => warnings.push(args.join(' ')) },
    fetch(url, request) {
      // Leave the unrelated dashboard snapshot pending. Tests drive the same
      // handlers used by the initial load and the two pairing buttons.
      if (url === '/api/snapshot') return new Promise(() => {});
      requests.push({ url, ...request });
      const reply = replies.shift();
      assert.ok(reply, `Unexpected request to ${url}`);
      return reply();
    },
    setTimeout: setTimer,
    clearTimeout: id => timers.delete(id),
    setInterval: (callback, delay) => setTimer(callback, delay, delay),
    clearInterval: id => timers.delete(id)
  });
  vm.runInContext(script, context, { filename: 'dashboard.html' });

  function session(overrides = {}) {
    return {
      cluster_endpoint: '192.0.2.10:50051', ca_fingerprint: 'ef'.repeat(32), pairing_token: token,
      expires_at_epoch_s: now / 1000 + 60, qr_png_data_url: 'data:image/png;base64,QUJD',
      confirmed: false, ...overrides
    };
  }

  return {
    element, replies, requests, warnings, advance, session,
    feedback: () => element('pairingFeedback').textContent,
    create: () => context.fetchNewPairingToken(),
    confirm: () => {
      element('inputOperatorPin').value = pin;
      return context.confirmCurrentPairing();
    }
  };
}

function respond(ui, data, ok = true) {
  ui.replies.push(async () => ({ ok, json: async () => data }));
}

function assertNoSession(ui) {
  assert.equal(ui.element('valToken').textContent, 'Unavailable');
  assert.equal(ui.element('valConfirmedStatus').textContent, 'NO ACTIVE SESSION');
  assert.equal(ui.element('pairingQrImg').hidden, true);
  assert.equal(ui.element('pairingQrImg').src, undefined);
  assert.equal(ui.element('inputOperatorPin').disabled, true);
  assert.equal(ui.element('authorizePairing').disabled, true);
}

test('backend loss after a code was displayed shows recovery, removes stale values, and permits retry', async () => {
  const ui = dashboard();
  respond(ui, ui.session());
  await ui.create();
  assert.equal(ui.element('valToken').textContent, token);
  ui.replies.push(async () => { throw new Error(marker); });
  await ui.create();
  assert.match(ui.feedback(), /Could not create a pairing code.*New Pairing Code/);
  assertNoSession(ui);
  assert.equal(ui.element('newPairingCode').disabled, false);
  assert.doesNotMatch(ui.feedback(), new RegExp(marker));
  assert.deepEqual(ui.warnings, []);

  respond(ui, ui.session({ pairing_token: nextToken }));
  await ui.create();
  assert.equal(ui.element('valToken').textContent, nextToken);
  assert.equal(ui.element('valConfirmedStatus').textContent, 'AWAITING CONFIRMATION');
  assert.equal(ui.element('authorizePairing').disabled, false);
});

test('live status region and initial load use the same request as New Pairing Code', () => {
  assert.match(html, /id="pairingFeedback"[^>]*role="status"[^>]*aria-live="polite"/);
  assert.match(html, /id="newPairingCode"[^>]*onclick="fetchNewPairingToken\(\)"/);
  assert.match(script, /loadSnapshot\(\)\.then\(\(\) => \{\s*fetchNewPairingToken\(\)/);
  assert.match(html, /#pairingQrImg\[hidden\]\s*\{\s*display:\s*none\s*;/);
});

test('rejected HTTP, malformed JSON and invalid or already expired sessions fail closed', async () => {
  const ui = dashboard();
  const fixtures = [
    { ok: false, json: () => assert.fail('Should ignore the rejected response body') },
    { ok: true, json: async () => { throw new SyntaxError(marker); } },
    { ok: true, json: async () => ui.session({ confirmed: 'false' }) },
    { ok: true, json: async () => ui.session({ qr_png_data_url: 'https://example.invalid/qr' }) },
    { ok: true, json: async () => ui.session({ pairing_token: 'invalid' }) },
    { ok: true, json: async () => ui.session({ pairing_token: token + '\n' }) },
    { ok: true, json: async () => ui.session({ expires_at_epoch_s: 1_800_000_000 }) }
  ];
  for (const fixture of fixtures) {
    ui.replies.push(async () => fixture);
    await ui.create();
    assert.match(ui.feedback(), /Could not create/);
    assertNoSession(ui);
    assert.equal(ui.element('newPairingCode').disabled, false);
  }
  assert.deepEqual(ui.warnings, []);
});

for (const stallAt of ['fetch', 'body']) {
  test(`a stalled ${stallAt} times out and its late result leaves a newer request alone`, async () => {
    const ui = dashboard();
    const old = deferred();
    ui.replies.push(() => stallAt === 'fetch' ? old.promise : Promise.resolve({ ok: true, json: () => old.promise }));
    const oldRequest = ui.create();
    await Promise.resolve();
    const readingCode = ui.element('newPairingCode');
    assert.equal(readingCode.disabled, true);
    assert.match(ui.feedback(), /Creating/);
    await ui.create();
    assert.equal(ui.requests.length, 1);
    assert.equal(ui.requests[0].method, 'POST');
    assert.equal(ui.requests[0].headers['X-Requested-With'], 'XMLHttpRequest');
    ui.advance(10_000);
    assert.equal(ui.requests[0].signal.aborted, true);
    assert.match(ui.feedback(), /Could not create/);
    assertNoSession(ui);
    assert.equal(readingCode.disabled, false);

    const next = deferred();
    ui.replies.push(() => next.promise);
    const nextRequest = ui.create();
    const expiredResult = ui.session();
    old.resolve(stallAt === 'fetch' ? { ok: true, json: async () => expiredResult } : expiredResult);
    await oldRequest;
    assert.equal(readingCode.disabled, true);
    assert.match(ui.feedback(), /Creating/);
    assertNoSession(ui);
    next.resolve({ ok: true, json: async () => ui.session({ pairing_token: nextToken }) });
    await nextRequest;
    assert.equal(ui.element('valToken').textContent, nextToken);
    assert.equal(readingCode.disabled, false);
  });
}

test('confirmation requires strict success and the current token, with fixed feedback and deliberate retry', async () => {
  const ui = dashboard();
  respond(ui, ui.session());
  await ui.create();
  const authorized = { success: true, confirmed: true, token };
  const failures = [
    async () => { throw new Error(marker); },
    async () => ({ ok: false, json: () => assert.fail('Should ignore the rejected response body') }),
    async () => ({ ok: true, json: async () => { throw new SyntaxError(marker); } }),
    async () => ({ ok: true, json: async () => ({ ...authorized, success: 'true' }) }),
    async () => ({ ok: true, json: async () => ({ ...authorized, confirmed: false }) }),
    async () => ({ ok: true, json: async () => ({ ...authorized, token: nextToken }) })
  ];
  for (const failure of failures) {
    ui.replies.push(failure);
    await ui.confirm();
    assert.match(ui.feedback(), /Could not authorize/);
    assert.doesNotMatch(ui.feedback(), new RegExp(`${marker}|${token}|${pin}`));
    assert.equal(ui.element('valConfirmedStatus').textContent, 'AWAITING CONFIRMATION');
    assert.equal(ui.element('authorizePairing').disabled, false);
  }

  respond(ui, authorized);
  await ui.confirm();
  assert.equal(ui.element('valConfirmedStatus').textContent, 'CONFIRMED');
  assert.equal(ui.element('authorizePairing').disabled, true);
  assert.equal(ui.element('inputOperatorPin').value, '');
  assert.deepEqual(ui.warnings, []);
  assert.equal(ui.requests.at(-1).url, '/api/pair/confirm');
  assert.deepEqual(JSON.parse(ui.requests.at(-1).body), { token, pin });
});

test('expiry aborts outstanding confirmation and late authorization cannot revive it or replace a new code', async () => {
  const ui = dashboard();
  const first = ui.session();
  first.expires_at_epoch_s -= 58;
  respond(ui, first);
  await ui.create();
  const old = deferred();
  ui.replies.push(async () => ({ ok: true, json: () => old.promise }));
  const oldRequest = ui.confirm();
  await Promise.resolve();
  assert.equal(ui.element('newPairingCode').disabled, true);
  ui.advance(2_000);
  assert.equal(ui.requests[1].signal.aborted, true);
  assert.match(ui.feedback(), /expired.*New Pairing Code/);
  assertNoSession(ui);

  const next = deferred();
  ui.replies.push(() => next.promise);
  const nextRequest = ui.create();
  old.resolve({ success: true, confirmed: true, token });
  await oldRequest;
  assert.equal(ui.element('newPairingCode').disabled, true);
  assertNoSession(ui);
  next.resolve({ ok: true, json: async () => ui.session({ pairing_token: nextToken, confirmed: true }) });
  await nextRequest;
  assert.equal(ui.element('valToken').textContent, nextToken);
  assert.equal(ui.element('valConfirmedStatus').textContent, 'CONFIRMED');
});

test('a confirmation body stalled for ten seconds can be retried while its code remains valid', async () => {
  const ui = dashboard();
  respond(ui, ui.session());
  await ui.create();
  const stalled = deferred();
  ui.replies.push(async () => ({ ok: true, json: () => stalled.promise }));
  const pending = ui.confirm();
  await Promise.resolve();
  ui.advance(10_000);
  assert.match(ui.feedback(), /Could not authorize/);
  assert.equal(ui.requests[1].signal.aborted, true);
  assert.equal(ui.element('authorizePairing').disabled, false);
  respond(ui, { success: true, confirmed: true, token });
  await ui.confirm();
  stalled.resolve({ success: false, confirmed: false, token });
  await pending;
  assert.equal(ui.element('valConfirmedStatus').textContent, 'CONFIRMED');
});
