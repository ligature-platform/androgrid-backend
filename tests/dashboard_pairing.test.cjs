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

const settle = () => new Promise(setImmediate);

async function dashboard({ startup, snapshot } = {}) {
  const controls = new Map();
  const replies = [startup ?? (async () => ({ ok: false, status: 500 }))];
  const requests = [];
  const streams = [];
  const warnings = [];
  const timers = new Map();
  let timerId = 0;
  let now = 1_800_000_000_000;

  function element(id) {
    if (!controls.has(id)) {
      const tag = html.match(new RegExp(`<[^>]+\\bid="${id}"[^>]*>`))?.[0] ?? '';
      controls.set(id, {
        textContent: '', value: '', src: '', href: tag.match(/\bhref="([^"]*)"/)?.[1], style: {}, children: [],
        hidden: /\s+hidden(?=[\s=>])/.test(tag), disabled: /\s+disabled(?=[\s=>])/.test(tag),
        get innerText() { return this.textContent; },
        set innerText(value) { this.textContent = value; },
        removeAttribute(name) { this[name] = ''; },
        insertBefore(child) { this.children.unshift(child); }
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
    Date: class extends Date { static now() { return now; } },
    document: { getElementById: element, createElement: () => ({}) },
    EventSource: class {
      constructor(url) {
        streams.push({ url, nodeCount: element('valTotalNodes').innerText });
      }
    },
    console: { error: (...args) => warnings.push(args.join(' ')), warn: (...args) => warnings.push(args.join(' ')) },
    fetch(url, request) {
      if (url === '/api/snapshot') return snapshot ?? new Promise(() => {});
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
  await settle();
  if (!startup) requests.length = 0;

  function session(overrides = {}) {
    return {
      cluster_endpoint: '192.0.2.10:50051', ca_fingerprint: 'ef'.repeat(32), pairing_token: token,
      expires_at_epoch_s: now / 1000 + 60, qr_png_data_url: 'data:image/png;base64,QUJD',
      confirmed: false, ...overrides
    };
  }

  return {
    element, replies, requests, streams, warnings, advance, session,
    feedback: () => element('pairingFeedback').textContent,
    create: () => context.fetchNewPairingToken(),
    jump: ms => { now += ms; },
    confirm: (credential = pin) => {
      element('inputOperatorPin').value = credential;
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
  assert.equal(ui.element('pairingQrImg').src, '');
  assert.equal(ui.element('inputOperatorPin').disabled, true);
  assert.equal(ui.element('authorizePairing').disabled, true);
}

test('backend loss after a code was displayed shows recovery, removes stale values, and permits retry', async () => {
  const ui = await dashboard();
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

test('pairing controls start inert with a polite live status region', async () => {
  const ui = await dashboard({ startup: () => new Promise(() => {}) });
  assert.match(html, /id="pairingFeedback"[^>]*role="status"[^>]*aria-live="polite"/);
  assert.match(html, /id="newPairingCode"[^>]*onclick="fetchNewPairingToken\(\)"/);
  assert.match(html, /#pairingQrImg\[hidden\]\s*\{\s*display:\s*none\s*;/);
  for (const [id, attr] of [['pairingQrImg', 'hidden'], ['inputOperatorPin', 'disabled'], ['authorizePairing', 'disabled']]) {
    assert.match(html, new RegExp(`<[^>]+id="${id}"[^>]+\\s${attr}(?=[\\s=>])`));
    assert.equal(ui.element(id)[attr], true);
  }
});

test('automatic pairing progresses with a stalled snapshot and snapshot renders before SSE without re-pairing', async () => {
  const pendingSnapshot = deferred();
  const initial = deferred();
  const ui = await dashboard({ startup: () => initial.promise, snapshot: pendingSnapshot.promise });
  assert.deepEqual(ui.requests.map(request => request.url), ['/api/pair']);
  assert.deepEqual(ui.streams, []);
  initial.resolve({ ok: true, json: async () => ui.session() });
  await settle();
  assert.equal(ui.element('valToken').textContent, token);
  respond(ui, ui.session({ pairing_token: nextToken }));
  await ui.create();

  pendingSnapshot.resolve({ ok: true, json: async () => ({ metrics: { total_nodes: 7 } }) });
  await settle();
  assert.deepEqual(ui.streams, [{ url: '/api/events', nodeCount: 7 }]);
  assert.equal(ui.requests.length, 2);
  assert.equal(ui.element('valToken').textContent, nextToken);
  assert.deepEqual(ui.warnings, []);
});

test('rejected HTTP, malformed JSON and invalid sessions fail closed', async () => {
  const ui = await dashboard();
  const fixtures = [
    { ok: false, status: 500 },
    { ok: true, json: async () => { throw new SyntaxError(marker); } },
    { ok: true, json: async () => null },
    { ok: true, json: async () => ui.session({ cluster_endpoint: '   ' }) },
    { ok: true, json: async () => ui.session({ ca_fingerprint: 'not a fingerprint' }) },
    { ok: true, json: async () => ui.session({ confirmed: 'false' }) },
    { ok: true, json: async () => ui.session({ qr_png_data_url: 'https://example.invalid/qr' }) },
    { ok: true, json: async () => ui.session({ pairing_token: 'invalid' }) },
    { ok: true, json: async () => ui.session({ pairing_token: token + '\n' }) },
    { ok: true, json: async () => ui.session({ expires_at_epoch_s: Number.MAX_SAFE_INTEGER + 1 }) }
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

test('an otherwise valid expired response suggests checking clocks and never becomes active', async () => {
  const ui = await dashboard();
  respond(ui, ui.session({ expires_at_epoch_s: 1_800_000_000 }));
  await ui.create();
  assert.match(ui.feedback(), /already expired.*Check the clock/);
  assertNoSession(ui);
});

test('a pairing response cannot set a non-HTTP APK download URL', async () => {
  const ui = await dashboard();
  const link = ui.element('btnApkDirectDownload');
  const original = link.href;
  assert.ok(original);
  respond(ui, ui.session({ apk_download_url: 'javascript:fixture' }));
  await ui.create();
  assert.equal(link.href, original);
  assert.equal(ui.element('valToken').textContent, token);
});

for (const stallAt of ['fetch', 'body']) {
  test(`a stalled ${stallAt} times out and its late result leaves a newer request alone`, async () => {
    const ui = await dashboard();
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
  const ui = await dashboard();
  respond(ui, ui.session());
  await ui.create();
  const authorized = { success: true, confirmed: true, token };
  const failures = [
    async () => { throw new Error(marker); },
    async () => ({ ok: false, status: 500 }),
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
  const ui = await dashboard();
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
  const ui = await dashboard();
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

test('confirmation accepts trimmed credentials of six or 64 characters and rejects other lengths', async () => {
  const ui = await dashboard();
  respond(ui, ui.session());
  await ui.create();
  for (const wrong of [' ', '12345', '1234567', 'x'.repeat(63), 'x'.repeat(65)]) await ui.confirm(wrong);
  assert.equal(ui.requests.length, 1);
  assert.match(ui.feedback(), /6-character.*64-character/);
  for (const credential of ['op-PIN', 'Z!'.repeat(32)]) {
    respond(ui, { success: true, confirmed: true, token });
    await ui.confirm(`  ${credential}  `);
    assert.equal(JSON.parse(ui.requests.at(-1).body).pin, credential);
    assert.equal(ui.element('valConfirmedStatus').textContent, 'CONFIRMED');
    respond(ui, ui.session());
    await ui.create();
  }
});

test('expiry checked at authorization time and duplicate in-flight confirmations do not POST', async () => {
  const ui = await dashboard();
  respond(ui, ui.session());
  await ui.create();
  const pending = deferred();
  ui.replies.push(() => pending.promise);
  const first = ui.confirm();
  await ui.confirm();
  assert.equal(ui.requests.length, 2);
  pending.resolve({ ok: false, status: 500 });
  await first;
  ui.jump(60_000); // The interval has not run yet.
  await ui.confirm();
  assert.equal(ui.requests.length, 2);
  assertNoSession(ui);
});

test('documented HTTP failures use fixed guidance and only dead confirmations clear the current code', async () => {
  const ui = await dashboard();
  let bodiesRead = 0;
  const reject = status => ui.replies.push(async () => ({
    ok: false, status, json() { bodiesRead++; return { error: marker, token, pin }; }
  }));
  reject(503);
  await ui.create();
  assert.match(ui.feedback(), /Pairing is unavailable.*pairing is enabled/);
  assertNoSession(ui);

  for (const [status, guidance] of [
    [401, /PIN or confirmation token was rejected/], [403, /refused.*Reload/],
    [429, /limiting confirmation attempts.*Wait.*If this code is still rejected, select New Pairing Code/],
    [503, /pairing is enabled/],
    [404, /no longer active.*New Pairing Code/], [410, /no longer active.*New Pairing Code/]
  ]) {
    respond(ui, ui.session());
    await ui.create();
    reject(status);
    await ui.confirm();
    assert.match(ui.feedback(), guidance);
    assert.doesNotMatch(ui.feedback(), new RegExp(`${marker}|${token}|${pin}`));
    if (status === 404 || status === 410) {
      assertNoSession(ui);
      const count = ui.requests.length;
      await ui.confirm();
      assert.equal(ui.requests.length, count);
    } else {
      assert.equal(ui.element('valToken').textContent, token);
      assert.equal(ui.element('authorizePairing').disabled, false);
    }
  }
  assert.equal(bodiesRead, 0);
  assert.deepEqual(ui.warnings, []);
});
