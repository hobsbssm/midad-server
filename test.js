'use strict';

/*
 * End-to-end test for the Midad server using a hand-written raw WebSocket
 * client (no `ws` dependency — the same RFC 6455 rules, client side:
 * masked frames out, unmasked frames in).
 *
 * Run: node test.js
 * Spawns server.js on a random port twice: once with the default 15-minute
 * code TTL for the main flow, once with CODE_TTL_MS=1000 for expiry and
 * rate-limit checks. Exits non-zero if any check fails.
 */

const net = require('net');
const http = require('http');
const crypto = require('crypto');
const { spawn } = require('child_process');
const path = require('path');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

let passed = 0;
let failed = 0;
function check(name, cond, extra) {
  if (cond) {
    passed += 1;
    console.log(`  PASS ${name}`);
  } else {
    failed += 1;
    console.log(`  FAIL ${name}${extra ? ' — ' + extra : ''}`);
  }
}

// ------------------------------------------------------------ raw WS client

function encodeClientFrame(opcode, payload, fin = true) {
  const len = payload.length;
  let headerLen = 2;
  if (len >= 126 && len < 65536) headerLen = 4;
  else if (len >= 65536) headerLen = 10;
  const header = Buffer.alloc(headerLen);
  header[0] = (fin ? 0x80 : 0) | opcode;
  if (len < 126) {
    header[1] = 0x80 | len;
  } else if (len < 65536) {
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  const maskKey = crypto.randomBytes(4);
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i++) masked[i] = payload[i] ^ maskKey[i & 3];
  return Buffer.concat([header, maskKey, masked]);
}

class RawWS {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.queue = []; // {kind:'text'|'binary'|'pong'|'close', data}
    this.waiters = [];
    this.fragOpcode = 0;
    this.fragChunks = [];
    socket.on('data', (chunk) => this.feed(chunk));
    socket.on('error', () => {});
  }

  static connect(port) {
    return new Promise((resolve, reject) => {
      const key = crypto.randomBytes(16).toString('base64');
      const socket = net.connect(port, '127.0.0.1', () => {
        socket.write(
          'GET / HTTP/1.1\r\n' +
            `Host: 127.0.0.1:${port}\r\n` +
            'Upgrade: websocket\r\n' +
            'Connection: Upgrade\r\n' +
            `Sec-WebSocket-Key: ${key}\r\n` +
            'Sec-WebSocket-Version: 13\r\n' +
            '\r\n'
        );
      });
      let handshake = Buffer.alloc(0);
      const onData = (chunk) => {
        handshake = Buffer.concat([handshake, chunk]);
        const end = handshake.indexOf('\r\n\r\n');
        if (end === -1) return;
        socket.removeListener('data', onData);
        const head = handshake.subarray(0, end).toString('latin1');
        const rest = handshake.subarray(end + 4);
        const expectedAccept = crypto
          .createHash('sha1')
          .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
          .digest('base64');
        if (!head.startsWith('HTTP/1.1 101')) {
          reject(new Error('handshake failed: ' + head.split('\r\n')[0]));
          return;
        }
        if (!head.includes('Sec-WebSocket-Accept: ' + expectedAccept)) {
          reject(new Error('bad Sec-WebSocket-Accept'));
          return;
        }
        const client = new RawWS(socket);
        if (rest.length) client.feed(rest);
        resolve(client);
      };
      socket.on('data', onData);
      socket.on('error', reject);
    });
  }

  feed(chunk) {
    this.buffer = this.buffer.length
      ? Buffer.concat([this.buffer, chunk])
      : chunk;
    for (;;) {
      const buf = this.buffer;
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0;
      const opcode = buf[0] & 0x0f;
      let len = buf[1] & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buf.length < offset + 2) return;
        len = buf.readUInt16BE(offset);
        offset += 2;
      } else if (len === 127) {
        if (buf.length < offset + 8) return;
        len = Number(buf.readBigUInt64BE(offset));
        offset += 8;
      }
      if (buf.length < offset + len) return;
      const payload = Buffer.from(buf.subarray(offset, offset + len));
      this.buffer = buf.subarray(offset + len);
      this.handleFrame(fin, opcode, payload);
    }
  }

  handleFrame(fin, opcode, payload) {
    if (opcode === 0x9) {
      this.socket.write(encodeClientFrame(0xa, payload)); // pong
      return;
    }
    if (opcode === 0xa) return this.push({ kind: 'pong', data: payload });
    if (opcode === 0x8) return this.push({ kind: 'close', data: payload });
    if (opcode === 0x1 || opcode === 0x2) {
      if (fin) return this.deliver(opcode, payload);
      this.fragOpcode = opcode;
      this.fragChunks = [payload];
      return;
    }
    if (opcode === 0x0) {
      this.fragChunks.push(payload);
      if (fin) {
        const full = Buffer.concat(this.fragChunks);
        const op = this.fragOpcode;
        this.fragOpcode = 0;
        this.fragChunks = [];
        this.deliver(op, full);
      }
    }
  }

  deliver(opcode, payload) {
    if (opcode === 0x1) {
      let obj = null;
      try {
        obj = JSON.parse(payload.toString('utf8'));
      } catch (_) {
        /* leave null */
      }
      this.push({ kind: 'text', data: obj, raw: payload.toString('utf8') });
    } else {
      this.push({ kind: 'binary', data: payload });
    }
  }

  push(msg) {
    const idx = this.waiters.findIndex((w) => w.pred(msg));
    if (idx !== -1) {
      const [w] = this.waiters.splice(idx, 1);
      w.resolve(msg);
    } else {
      this.queue.push(msg);
    }
  }

  waitFor(pred, desc, timeoutMs = 4000) {
    const idx = this.queue.findIndex(pred);
    if (idx !== -1) {
      const [msg] = this.queue.splice(idx, 1);
      return Promise.resolve(msg);
    }
    return new Promise((resolve, reject) => {
      const waiter = { pred, resolve };
      this.waiters.push(waiter);
      setTimeout(() => {
        const i = this.waiters.indexOf(waiter);
        if (i !== -1) {
          this.waiters.splice(i, 1);
          reject(new Error(`timeout waiting for ${desc}`));
        }
      }, timeoutMs);
    });
  }

  waitText(t, desc) {
    return this.waitFor(
      (m) => m.kind === 'text' && m.data && m.data.t === t,
      desc || `text t=${t}`
    ).then((m) => m.data);
  }

  async expectNone(pred, desc, ms = 350) {
    await sleep(ms);
    const idx = this.queue.findIndex(pred);
    if (idx !== -1) {
      const [msg] = this.queue.splice(idx, 1);
      check(desc, false, `unexpected message: ${JSON.stringify(msg.data).slice(0, 120)}`);
    } else {
      check(desc, true);
    }
  }

  sendText(obj) {
    this.socket.write(
      encodeClientFrame(0x1, Buffer.from(JSON.stringify(obj), 'utf8'))
    );
  }

  sendBinary(buf, fragmentSizes) {
    if (!fragmentSizes) {
      this.socket.write(encodeClientFrame(0x2, buf));
      return;
    }
    let offset = 0;
    fragmentSizes.forEach((size, i) => {
      const chunk = buf.subarray(offset, offset + size);
      offset += size;
      const last = i === fragmentSizes.length - 1;
      this.socket.write(
        encodeClientFrame(i === 0 ? 0x2 : 0x0, chunk, last)
      );
    });
  }

  sendPing(payload) {
    this.socket.write(encodeClientFrame(0x9, Buffer.from(payload)));
  }

  close() {
    try {
      this.socket.write(encodeClientFrame(0x8, Buffer.from([0x03, 0xe8])));
      this.socket.end();
    } catch (_) {
      /* ignore */
    }
  }

  destroy() {
    this.socket.destroy();
  }
}

// --------------------------------------------------------------- server mgmt

function startServer(extraEnv) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, [path.join(__dirname, 'server.js')], {
      env: { ...process.env, PORT: '0', ...extraEnv },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    proc.stdout.on('data', (d) => {
      out += d;
      const m = out.match(/listening on port (\d+)/);
      if (m) resolve({ proc, port: parseInt(m[1], 10) });
    });
    proc.stderr.on('data', (d) => process.stderr.write('[server] ' + d));
    proc.on('exit', (code) => reject(new Error('server exited: ' + code)));
    setTimeout(() => reject(new Error('server start timeout')), 5000);
  });
}

function httpPost(port, pathName, obj) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify(obj);
    const req = http.request(
      { host: '127.0.0.1', port, path: pathName, method: 'POST',
        headers: { 'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body) } },
      (res) => {
        let data = '';
        res.on('data', (d) => (data += d));
        res.on('end', () => resolve({ status: res.statusCode,
          body: data, json: JSON.parse(data || '{}') }));
      });
    req.on('error', reject);
    req.end(body);
  });
}

function httpGet(port, pathName) {
  return new Promise((resolve, reject) => {
    http
      .get({ host: '127.0.0.1', port, path: pathName }, (res) => {
        let body = '';
        res.on('data', (d) => (body += d));
        res.on('end', () => resolve({ status: res.statusCode, body }));
      })
      .on('error', reject);
  });
}

// --------------------------------------------------------------------- tests

async function mainFlow() {
  console.log('— main flow (default TTL) —');
  const { proc, port } = await startServer({});
  try {
    const health0 = await httpGet(port, '/health');
    const healthJson = JSON.parse(health0.body);
    check('GET /health 200 + status ok', health0.status === 200 && healthJson.status === 'ok');
    check('GET /health has audit counts', typeof healthJson.audit.created === 'number');

    const landing = await httpGet(port, '/');
    check('GET / landing page mentions مداد', landing.status === 200 && landing.body.includes('مداد'));

    const host = await RawWS.connect(port);
    const ctrl = await RawWS.connect(port);

    host.sendText({ t: 'create', name: 'أحمد', device: 'Redmi Note 10' });
    const created = await host.waitText('created');
    check('create -> code XXXX-XXXX', /^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(created.code), created.code);
    const expiresInMs = new Date(created.expiresAt).getTime() - Date.now();
    check('expiresAt ≈ 15 minutes ahead', expiresInMs > 14 * 60 * 1000 && expiresInMs <= 15 * 60 * 1000, String(expiresInMs));

    host.sendText({ t: 'create', name: 'x', device: 'y' });
    const dupErr = await host.waitText('error');
    check('second create on same connection rejected', dupErr.msg === 'already_in_session', dupErr.msg);

    ctrl.sendText({ t: 'join', code: 'AAAA-AAAA', name: 'سارة', device: 'Galaxy A54' });
    const wrongErr = await ctrl.waitText('error');
    check('join with wrong code -> invalid_code', wrongErr.msg === 'invalid_code', wrongErr.msg);

    // Accept the code typed without the dash, lowercase.
    ctrl.sendText({
      t: 'join',
      code: created.code.replace('-', '').toLowerCase(),
      name: 'سارة',
      device: 'Galaxy A54',
    });
    const waiting = await ctrl.waitText('waiting');
    check('join correct code -> waiting', waiting.t === 'waiting');
    const request = await host.waitText('request');
    check('host gets request with name/device', request.name === 'سارة' && request.device === 'Galaxy A54');

    const ctrl2 = await RawWS.connect(port);
    ctrl2.sendText({ t: 'join', code: created.code, name: 'ثالث', device: 'X' });
    const busyErr = await ctrl2.waitText('error');
    check('second controller while pending -> session_busy', busyErr.msg === 'session_busy', busyErr.msg);
    ctrl2.close();

    ctrl.sendText({ t: 'gesture', kind: 'tap', x: 0.5, y: 0.5 });
    await host.expectNone(
      (m) => m.kind === 'text' && m.data && m.data.t === 'gesture',
      'gesture before approval is dropped'
    );

    host.sendText({
      t: 'approve',
      perms: { view: true, touch: false, files: true, voice: false, clipboard: true },
    });
    const hostApproved = await host.waitText('approved');
    const ctrlApproved = await ctrl.waitText('approved');
    check('both sides get approved', !!hostApproved && !!ctrlApproved);
    check('host approved.peer is controller', hostApproved.peer.name === 'سارة');
    check('controller approved.peer is host', ctrlApproved.peer.name === 'أحمد');
    check('approved perms echoed', ctrlApproved.perms.view === true && ctrlApproved.perms.touch === false);

    ctrl.sendText({ t: 'gesture', kind: 'tap', x: 0.1, y: 0.2 });
    ctrl.sendText({ t: 'nav', action: 'back' });
    await host.expectNone(
      (m) => m.kind === 'text' && m.data && ['gesture', 'nav'].includes(m.data.t),
      'gesture/nav dropped without touch permission'
    );
    ctrl.sendText({ t: 'text', text: 'مرحبا' });
    const textMsg = await host.waitText('text');
    check('text relayed with clipboard permission even without touch',
      textMsg.text === 'مرحبا');

    ctrl.sendText({ t: 'quality', profile: 'balanced' });
    const quality = await host.waitText('quality');
    check('quality always relayed after approval', quality.profile === 'balanced');

    const frame100k = Buffer.alloc(100 * 1024, 0xab);
    frame100k[0] = 1;
    host.sendBinary(frame100k);
    const gotFrame = await ctrl.waitFor((m) => m.kind === 'binary', 'screen frame 100KB');
    check('screen frame 100KB relayed byte-identical', sha256(gotFrame.data) === sha256(frame100k));

    const frameBig = Buffer.alloc(1536 * 1024);
    for (let i = 0; i < frameBig.length; i++) frameBig[i] = i % 251;
    frameBig[0] = 1;
    host.sendBinary(frameBig, [500 * 1024, 500 * 1024, frameBig.length - 1000 * 1024]);
    const gotBig = await ctrl.waitFor(
      (m) => m.kind === 'binary' && m.data.length === frameBig.length,
      'screen frame 1.5MB fragmented',
      8000
    );
    check('screen frame 1.5MB fragmented relayed byte-identical', sha256(gotBig.data) === sha256(frameBig));

    const audio = Buffer.alloc(4096, 0x11);
    audio[0] = 2;
    ctrl.sendBinary(audio);
    await host.expectNone(
      (m) => m.kind === 'binary',
      'audio dropped without voice permission'
    );

    const fakeScreen = Buffer.alloc(2048, 0x22);
    fakeScreen[0] = 1;
    ctrl.sendBinary(fakeScreen);
    await host.expectNone(
      (m) => m.kind === 'binary',
      'screen frame from controller dropped (wrong direction)'
    );

    host.sendText({ t: 'perms', perms: { touch: true, voice: true } });
    const permsMsg = await ctrl.waitText('perms');
    check(
      'perms update relayed and merged',
      permsMsg.perms.touch === true && permsMsg.perms.voice === true && permsMsg.perms.view === true
    );

    ctrl.sendText({ t: 'gesture', kind: 'swipe', x: 0.2, y: 0.8, x2: 0.2, y2: 0.3, dur: 250 });
    const gesture = await host.waitText('gesture');
    check('gesture relayed with touch permission, fields preserved',
      gesture.kind === 'swipe' && gesture.dur === 250 && gesture.x === 0.2);

    ctrl.sendBinary(audio);
    const gotAudio = await host.waitFor((m) => m.kind === 'binary', 'audio after voice perm');
    check('audio relayed with voice permission', sha256(gotAudio.data) === sha256(audio));

    host.sendText({ t: 'pause', on: true });
    const pauseMsg = await ctrl.waitText('pause');
    check('pause relayed to controller', pauseMsg.on === true);
    host.sendBinary(frame100k);
    await ctrl.expectNone((m) => m.kind === 'binary', 'screen frame dropped while paused');
    host.sendText({ t: 'pause', on: false });
    await ctrl.waitText('pause');
    host.sendBinary(frame100k);
    const afterPause = await ctrl.waitFor((m) => m.kind === 'binary', 'screen frame after unpause');
    check('screen frame relayed again after unpause', afterPause.data.length === frame100k.length);

    ctrl.sendText({ t: 'file_offer', id: 7, name: 'صورة.jpg', size: 12345 });
    const offer = await host.waitText('file_offer');
    check('file_offer relayed with files permission', offer.id === 7 && offer.size === 12345);
    host.sendText({ t: 'file_accept', id: 7 });
    const accept = await ctrl.waitText('file_accept');
    check('file_accept relayed back', accept.id === 7);
    const chunk = Buffer.alloc(8192, 0x33);
    chunk[0] = 3;
    chunk[1] = 7;
    ctrl.sendBinary(chunk);
    const gotChunk = await host.waitFor((m) => m.kind === 'binary', 'file chunk');
    check('file chunk (type 3) relayed byte-identical', sha256(gotChunk.data) === sha256(chunk));
    ctrl.sendText({ t: 'file_done', id: 7 });
    const done = await host.waitText('file_done');
    check('file_done relayed', done.id === 7);

    ctrl.sendText({ t: 'clipboard', text: 'نص منسوخ' });
    const clip = await host.waitText('clipboard');
    check('clipboard relayed with clipboard permission', clip.text === 'نص منسوخ');

    ctrl.sendPing('midad-ping');
    const pong = await ctrl.waitFor((m) => m.kind === 'pong', 'pong');
    check('ping -> pong with same payload', pong.data.toString() === 'midad-ping');

    ctrl.sendText({ t: 'end' });
    const ended = await host.waitText('ended');
    check('end -> peer gets ended', ended.t === 'ended');
    ctrl.sendText({ t: 'gesture', kind: 'tap', x: 0, y: 0 });
    await host.expectNone(
      (m) => m.kind === 'text' && m.data && m.data.t === 'gesture',
      'nothing relayed after session ended'
    );
    host.close();
    ctrl.close();

    // Reject flow + pending disconnect + peer_left on approved session.
    const host2 = await RawWS.connect(port);
    const ctrl3 = await RawWS.connect(port);
    host2.sendText({ t: 'create', name: 'مضيف٢', device: 'Pixel 8' });
    const created2 = await host2.waitText('created');
    ctrl3.sendText({ t: 'join', code: created2.code, name: 'متحكم٣', device: 'Y' });
    await ctrl3.waitText('waiting');
    await host2.waitText('request');
    host2.sendText({ t: 'reject' });
    const rejHost = await host2.waitText('request_rejected');
    const rejCtrl = await ctrl3.waitText('rejected');
    check('reject -> controller rejected, host back to waiting',
      rejHost.t === 'request_rejected' && rejCtrl.t === 'rejected');

    ctrl3.sendText({ t: 'join', code: created2.code, name: 'متحكم٣', device: 'Y' });
    const waiting3 = await ctrl3.waitText('waiting');
    await host2.waitText('request');
    check('same code can be joined again after reject', true);
    check('waiting carries resume token', typeof waiting3.token === 'string' && waiting3.token.length >= 32);
    check('created carries resume token', typeof created2.token === 'string' && created2.token.length >= 32);

    // Exact 1.6 failure: host socket dies while approve screen is up
    // (host went to Android accessibility settings). Session must survive.
    host2.destroy();
    const off1 = await ctrl3.waitText('peer_offline');
    check('pending host disconnect -> controller peer_offline (not ended)', off1.t === 'peer_offline');

    const host3 = await RawWS.connect(port);
    host3.sendText({ t: 'resume', code: created2.code, role: 'host', token: 'wrong-token' });
    const badResume = await host3.waitText('error');
    check('resume with wrong token -> resume_failed', badResume.msg === 'resume_failed');
    host3.sendText({ t: 'resume', code: created2.code, role: 'host', token: created2.token });
    const reqAgain = await host3.waitText('request');
    check('host resume -> request re-sent', reqAgain.name === 'متحكم٣');
    const back1 = await ctrl3.waitText('peer_back');
    check('controller told peer_back', back1.t === 'peer_back');

    host3.sendText({
      t: 'approve',
      perms: { view: true, touch: true, files: true, voice: true, clipboard: true },
    });
    await host3.waitText('approved');
    await ctrl3.waitText('approved');
    check('approve works after host resume', true);

    ctrl3.destroy(); // controller vanishes mid-session
    const off2 = await host3.waitText('peer_offline');
    check('approved controller disconnect -> host peer_offline', off2.t === 'peer_offline');
    const ctrl4 = await RawWS.connect(port);
    ctrl4.sendText({ t: 'resume', code: created2.code, role: 'controller', token: waiting3.token });
    const ctrlApproved2 = await ctrl4.waitText('approved');
    check('controller resume -> approved re-sent', ctrlApproved2.perms.touch === true);
    await host3.waitText('peer_back');
    ctrl4.sendText({ t: 'gesture', kind: 'tap', x: 0.3, y: 0.4 });
    const g2 = await host3.waitText('gesture');
    check('relay works after resume', g2.kind === 'tap');
    ctrl4.sendText({ t: 'end' });
    await host3.waitText('ended');
    host3.close();
    ctrl4.close();

    // 1.9 exact 1.8 loop at protocol level: competing resumes. The
    // newest resume wins; approve on the stale (unbound) socket is
    // rejected + audited, approve on the bound socket works.
    const host5 = await RawWS.connect(port);
    const ctrl5 = await RawWS.connect(port);
    host5.sendText({ t: 'create', name: 'مضيف٥', device: 'D' });
    const created5 = await host5.waitText('created');
    ctrl5.sendText({ t: 'join', code: created5.code, name: 'متحكم٥', device: 'E' });
    await ctrl5.waitText('waiting');
    await host5.waitText('request');
    const stale = await RawWS.connect(port);
    stale.sendText({ t: 'approve', perms: { view: true, touch: true } });
    const staleErr = await stale.waitText('error');
    check('approve on unbound socket -> invalid_state', staleErr.msg === 'invalid_state');
    host5.destroy();
    await ctrl5.waitText('peer_offline');
    const host6 = await RawWS.connect(port);
    host6.sendText({ t: 'resume', code: created5.code, role: 'host', token: created5.token });
    await host6.waitText('request');
    const host7 = await RawWS.connect(port);
    host7.sendText({ t: 'resume', code: created5.code, role: 'host', token: created5.token });
    await host7.waitText('request');
    check('second competing resume wins and re-sends request', true);
    host7.sendText({ t: 'approve', perms: { view: true, touch: true, files: true, clipboard: true } });
    await host7.waitText('approved');
    await ctrl5.waitText('approved');
    check('approve on newest bound socket works', true);
    const healthRace = JSON.parse((await httpGet(port, '/health')).body);
    check('approve_invalid audited', healthRace.audit.approve_invalid >= 1,
      JSON.stringify(healthRace.audit));
    check('resumed recent carries role/state',
      healthRace.recent.some((e) => e.event === 'resumed' && e.role === 'host' && e.state),
      JSON.stringify(healthRace.recent));
    host7.sendText({ t: 'end' });
    await ctrl5.waitText('ended');
    stale.close(); host6.close(); host7.close(); ctrl5.close();

    // ---- 2.0 full-audit scenarios ----
    // (a) Atomic approve-in-resume + join into pending/approved refused.
    const hA = await RawWS.connect(port);
    const cA = await RawWS.connect(port);
    hA.sendText({ t: 'create', name: 'مضيفA', device: 'D', instance: 'inst-hA' });
    const createdA = await hA.waitText('created');
    cA.sendText({ t: 'join', code: createdA.code, name: 'متحكمA', device: 'E', instance: 'inst-cA' });
    const waitingA = await cA.waitText('waiting');
    await hA.waitText('request');
    cA.destroy();
    await hA.waitText('peer_offline');
    const cHijack = await RawWS.connect(port);
    cHijack.sendText({ t: 'join', code: createdA.code, name: 'خاطف', device: 'X' });
    const hijackErr = await cHijack.waitText('error');
    check('join into pending (controller offline) -> session_busy',
      hijackErr.msg === 'session_busy', hijackErr.msg);
    cHijack.close();
    hA.destroy();
    await sleep(150);
    const hA2 = await RawWS.connect(port);
    hA2.sendText({ t: 'resume', code: createdA.code, role: 'host',
      token: createdA.token, instance: 'inst-hA', lastClose: 'eof',
      approvePerms: { view: true, touch: true, files: true, clipboard: true } });
    const approvedA = await hA2.waitText('approved');
    check('atomic approve-in-resume approves even with controller offline',
      approvedA.perms.touch === true);
    const cHijack2 = await RawWS.connect(port);
    cHijack2.sendText({ t: 'join', code: createdA.code, name: 'خاطف٢', device: 'X' });
    const hijack2Err = await cHijack2.waitText('error');
    check('join into approved (controller offline) -> session_busy',
      hijack2Err.msg === 'session_busy', hijack2Err.msg);
    cHijack2.close();
    const cA2 = await RawWS.connect(port);
    cA2.sendText({ t: 'resume', code: createdA.code, role: 'controller',
      token: waitingA.token, instance: 'inst-cA' });
    const cApprovedA = await cA2.waitText('approved');
    check('controller resume after atomic approve -> approved',
      cApprovedA.perms.view === true);
    hA2.sendText({ t: 'end' });
    await cA2.waitText('ended');
    hA2.close(); cA2.close();

    // (b) HTTPS approve fallback with host token; wrong token refused.
    const hB = await RawWS.connect(port);
    const cB = await RawWS.connect(port);
    hB.sendText({ t: 'create', name: 'مضيفB', device: 'D', instance: 'inst-hB' });
    const createdB = await hB.waitText('created');
    cB.sendText({ t: 'join', code: createdB.code, name: 'متحكمB', device: 'E', instance: 'inst-cB' });
    await cB.waitText('waiting');
    await hB.waitText('request');
    const badHttps = await httpPost(port, '/approve',
      { code: createdB.code, token: 'wrong', perms: { view: true } });
    check('HTTPS approve wrong token -> 403', badHttps.status === 403,
      String(badHttps.status));
    hB.destroy(); // host WS churns/dies: approve must still land via HTTPS
    await cB.waitText('peer_offline');
    const okHttps = await httpPost(port, '/approve',
      { code: createdB.code, token: createdB.token,
        perms: { view: true, touch: true, files: false, clipboard: true } });
    check('HTTPS approve with host token -> 200 approved',
      okHttps.status === 200 && okHttps.json.state === 'approved',
      okHttps.body);
    const cApprovedB = await cB.waitText('approved');
    check('controller notified of HTTPS approve', cApprovedB.perms.touch === true);
    const okHttps2 = await httpPost(port, '/approve',
      { code: createdB.code, token: createdB.token,
        perms: { view: true, touch: true } });
    check('HTTPS approve idempotent', okHttps2.status === 200);
    const endHttps = await httpPost(port, '/end',
      { code: createdB.code, token: createdB.token, role: 'host' });
    check('HTTPS end with host token -> 200', endHttps.status === 200);
    await cB.waitText('ended');
    cB.close();

    // (c) Competing-instance resume guard: different instance cannot
    // terminate a live recently-active socket; same instance can.
    const hC = await RawWS.connect(port);
    const cC = await RawWS.connect(port);
    hC.sendText({ t: 'create', name: 'مضيفC', device: 'D', instance: 'inst-1' });
    const createdC = await hC.waitText('created');
    cC.sendText({ t: 'join', code: createdC.code, name: 'متحكمC', device: 'E', instance: 'inst-cC' });
    await cC.waitText('waiting');
    await hC.waitText('request');
    const hOther = await RawWS.connect(port);
    hOther.sendText({ t: 'resume', code: createdC.code, role: 'host',
      token: createdC.token, instance: 'inst-2' });
    const busyErr2 = await hOther.waitText('error');
    check('resume from different instance while host live -> resume_busy',
      busyErr2.msg === 'resume_busy', busyErr2.msg);
    hOther.close();
    hC.sendText({ t: 'approve', perms: { view: true, touch: true } });
    await hC.waitText('approved');
    await cC.waitText('approved');
    check('original host still approves after resume_busy', true);
    hC.sendText({ t: 'end' });
    await cC.waitText('ended');
    hC.close(); cC.close();

    await sleep(200);
    const health1 = JSON.parse((await httpGet(port, '/health')).body);
    check(
      'audit counts recorded (created/approved/rejected/ended)',
      health1.audit.created >= 2 &&
        health1.audit.approved >= 2 &&
        health1.audit.rejected >= 1 &&
        health1.audit.ended >= 1,
      JSON.stringify(health1.audit)
    );
    check('no sessions left open', health1.sessions.total === 0, JSON.stringify(health1.sessions));
  } finally {
    proc.kill('SIGTERM');
  }
}

async function expiryAndRateLimitFlow() {
  console.log('— expiry + rate limit (CODE_TTL_MS=1000) —');
  const { proc, port } = await startServer({ CODE_TTL_MS: '1000' });
  try {
    const host = await RawWS.connect(port);
    host.sendText({ t: 'create', name: 'مضيف', device: 'D' });
    const created = await host.waitText('created');

    await sleep(1400); // let the code expire
    const ended = await host.waitText('ended');
    check('host notified ended/expired when code TTL passes', ended.reason === 'expired', JSON.stringify(ended));

    const ctrl = await RawWS.connect(port);
    ctrl.sendText({ t: 'join', code: created.code, name: 'متحكم', device: 'E' });
    const expiredErr = await ctrl.waitText('error');
    check('join with expired code -> expired_code', expiredErr.msg === 'expired_code', expiredErr.msg);

    let invalidCount = 0;
    let rateLimitedAt = -1;
    for (let i = 1; i <= 14; i++) {
      ctrl.sendText({ t: 'join', code: 'BBBB-BBBB', name: 'x', device: 'y' });
      const err = await ctrl.waitText('error');
      if (err.msg === 'invalid_code') invalidCount += 1;
      if (err.msg === 'rate_limited') {
        rateLimitedAt = i;
        break;
      }
    }
    check(
      'join rate limit: rate_limited after 10 failed attempts/min/IP',
      rateLimitedAt !== -1 && invalidCount >= 5,
      `invalid=${invalidCount} rateLimitedAt=${rateLimitedAt}`
    );

    const health = JSON.parse((await httpGet(port, '/health')).body);
    check('audit counts expiry', health.audit.expired >= 1, JSON.stringify(health.audit));

    host.close();
    ctrl.close();
  } finally {
    proc.kill('SIGTERM');
  }
}

(async () => {
  try {
    await mainFlow();
    await expiryAndRateLimitFlow();
  } catch (err) {
    failed += 1;
    console.log('  FAIL unexpected error — ' + err.message);
  }
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})();
