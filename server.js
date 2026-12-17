'use strict';

/*
 * Midad signaling & relay server — خادم إشارة وترحيل مداد
 *
 * Zero-dependency Node.js server. WebSocket (RFC 6455) is implemented by
 * hand on top of the HTTP upgrade: handshake, masked-frame decoding,
 * fragmentation, ping/pong, large text/binary frames (up to 2 MB).
 *
 * The server only relays between a host (the phone being helped) and a
 * controller (the helper). It never stores screen frames, audio, files,
 * or clipboard content. Permissions granted by the host are enforced here,
 * server-side: anything not allowed is dropped.
 */

const http = require('http');
const crypto = require('crypto');
const { TextDecoder } = require('util');

// ------------------------------------------------------------------ config

const PORT = process.env.PORT || 3000;
// Join-code lifetime. CODE_TTL_MS exists mainly so tests can use a short
// TTL; the production default is 15 minutes.
const CODE_TTL_MS =
  parseInt(process.env.CODE_TTL_MS || '', 10) > 0
    ? parseInt(process.env.CODE_TTL_MS, 10)
    : 15 * 60 * 1000;
const MAX_PAYLOAD = 2 * 1024 * 1024; // 2 MB per reassembled message
const MAX_CONNECTIONS = 1000;
const RATE_LIMIT_MAX = 10; // failed join attempts …
const RATE_LIMIT_WINDOW_MS = 60 * 1000; // … per IP per minute
const HEARTBEAT_MS = 20 * 1000;
// How long a session survives one side's socket dropping (host went to
// Android accessibility settings, MIUI froze the app, mobile NAT died).
// The side reconnects and resumes with its secret token; only after this
// grace does the session really end. Root fix for the 1.6 screenshot:
// approve failed with "connection cut" because the host socket had died
// while the approve screen was up and the session was already destroyed.
const RESUME_GRACE_MS =
  parseInt(process.env.RESUME_GRACE_MS || '', 10) > 0
    ? parseInt(process.env.RESUME_GRACE_MS, 10)
    : 5 * 60 * 1000;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
// No ambiguous characters (no 0/O, 1/I/L): codes are read aloud / typed.
const CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const utf8Strict = new TextDecoder('utf-8', { fatal: true });

// ------------------------------------------------------------------- state

const sessions = new Map(); // code -> session
const connections = new Set(); // WSConnection
const joinFailures = new Map(); // ip -> [timestamps of failed joins]
const expiredCodes = new Map(); // code -> when it expired (for error kind)
const startedAt = Date.now();

// In-memory audit: event counts + a capped ring of {event, at}.
// No names, codes, IPs or content are recorded. /health exposes counts only.
const auditCounts = {
  connected: 0,
  created: 0,
  joined: 0,
  approved: 0,
  rejected: 0,
  ended: 0,
  expired: 0,
  peer_left: 0,
  offline: 0,
  resumed: 0,
  approve_invalid: 0,
  approve_https: 0,
  resume_busy: 0,
};
const auditLog = [];
function audit(event, detail) {
  if (event in auditCounts) auditCounts[event] += 1;
  auditLog.push({ event, at: Date.now(), ...(detail || {}) });
  if (auditLog.length > 1000) auditLog.splice(0, auditLog.length - 1000);
}

// ------------------------------------------------------------- WS framing

function encodeFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  header[0] = 0x80 | opcode; // FIN + opcode; server frames are never masked
  return Buffer.concat([header, payload]);
}

class WSConnection {
  constructor(socket, ip) {
    this.socket = socket;
    this.ip = ip;
    this.buffer = Buffer.alloc(0);
    this.fragOpcode = 0; // 0 = no fragmented message in progress
    this.fragChunks = [];
    this.fragSize = 0;
    this.session = null;
    this.role = null; // 'host' | 'controller'
    this.info = { name: '', device: '' };
    this.alive = true; // heartbeat: set false on ping, true on pong
    this.missedPongs = 0;
    this.closed = false;
    this.gotMessage = false;
    this.idleTimer = null;
    this.bornAt = Date.now();
    this.instance = '';
    this.lastFrameAt = Date.now();
    this.closeReason = '';
  }

  sendFrame(opcode, payload) {
    if (this.closed || this.socket.destroyed) return;
    try {
      this.socket.write(encodeFrame(opcode, payload));
    } catch (_) {
      /* socket already gone; close handler cleans up */
    }
  }

  sendText(obj) {
    this.sendFrame(0x1, Buffer.from(JSON.stringify(obj), 'utf8'));
  }

  sendBinary(buf) {
    this.sendFrame(0x2, buf);
  }

  sendError(msg) {
    this.sendText({ t: 'error', msg });
  }

  // Protocol-level close: send a close frame, then end the socket.
  close(code, reason) {
    if (this.closed) return;
    this.closed = true;
    this.closeReason = reason || ('close_' + (code || 1000));
    const reasonBuf = Buffer.from(reason || '', 'utf8').subarray(0, 123);
    const payload = Buffer.alloc(2 + reasonBuf.length);
    payload.writeUInt16BE(code || 1000, 0);
    reasonBuf.copy(payload, 2);
    try {
      this.socket.write(encodeFrame(0x8, payload));
      this.socket.end();
    } catch (_) {
      /* ignore */
    }
    const t = setTimeout(() => this.socket.destroy(), 1000);
    if (t.unref) t.unref();
  }

  terminate() {
    if (this.closed) return;
    this.closed = true;
    if (!this.closeReason) this.closeReason = 'terminated';
    this.socket.destroy();
  }

  feed(chunk) {
    this.buffer = this.buffer.length
      ? Buffer.concat([this.buffer, chunk])
      : chunk;
    // Parse as many complete frames as the buffer currently holds.
    for (;;) {
      const frame = this.tryParseFrame();
      if (!frame) return; // incomplete, or connection closing
      if (!this.handleFrame(frame)) return;
    }
  }

  // Returns a frame {fin, opcode, payload}, or null when more bytes are
  // needed (or after initiating a protocol close).
  tryParseFrame() {
    const buf = this.buffer;
    if (buf.length < 2) return null;
    const b0 = buf[0];
    const b1 = buf[1];
    const fin = (b0 & 0x80) !== 0;
    const rsv = b0 & 0x70;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let offset = 2;

    if (rsv !== 0) return this.protocolError(1002, 'rsv bits set');
    if (!masked) return this.protocolError(1002, 'client frame not masked');

    if (len === 126) {
      if (buf.length < offset + 2) return null;
      len = buf.readUInt16BE(offset);
      offset += 2;
    } else if (len === 127) {
      if (buf.length < offset + 8) return null;
      const bigLen = buf.readBigUInt64BE(offset);
      offset += 8;
      if (bigLen > BigInt(MAX_PAYLOAD)) {
        return this.protocolError(1009, 'message too large');
      }
      len = Number(bigLen);
    }
    if (len > MAX_PAYLOAD) {
      return this.protocolError(1009, 'message too large');
    }

    const isControl = opcode >= 0x8;
    if (isControl && (!fin || len > 125)) {
      return this.protocolError(1002, 'invalid control frame');
    }

    if (buf.length < offset + 4) return null; // mask key
    const maskKey = buf.subarray(offset, offset + 4);
    offset += 4;
    if (buf.length < offset + len) return null; // payload incomplete

    const payload = Buffer.alloc(len);
    for (let i = 0; i < len; i++) {
      payload[i] = buf[offset + i] ^ maskKey[i & 3];
    }
    this.buffer = buf.subarray(offset + len);
    return { fin, opcode, payload };
  }

  protocolError(code, reason) {
    this.close(code, reason);
    return null;
  }

  // Returns false when parsing should stop (connection closing).
  handleFrame({ fin, opcode, payload }) {
    // Any frame (ping, text, binary) proves the peer is alive. Until
    // 1.8 only pong reset the heartbeat, so a proxy/NAT path that ate
    // control frames got a healthy phone terminated as "dead".
    this.alive = true;
    this.missedPongs = 0;
    this.lastFrameAt = Date.now();
    switch (opcode) {
      case 0x8: {
        // Close: echo a close frame, end socket. Session cleanup runs
        // from the socket 'close' handler.
        if (!this.closed) {
          this.closed = true;
          try {
            this.socket.write(encodeFrame(0x8, payload.subarray(0, 125)));
            this.socket.end();
          } catch (_) {
            /* ignore */
          }
          const t = setTimeout(() => this.socket.destroy(), 1000);
          if (t.unref) t.unref();
        }
        return false;
      }
      case 0x9: // ping -> pong with identical payload
        this.sendFrame(0xa, payload);
        return true;
      case 0xa: // pong
        this.alive = true;
        this.missedPongs = 0;
        return true;
      case 0x1:
      case 0x2: {
        if (this.fragOpcode !== 0) {
          this.close(1002, 'new message during fragmented message');
          return false;
        }
        if (fin) return this.deliver(opcode, payload);
        this.fragOpcode = opcode;
        this.fragChunks = [payload];
        this.fragSize = payload.length;
        return true;
      }
      case 0x0: {
        if (this.fragOpcode === 0) {
          this.close(1002, 'continuation without start');
          return false;
        }
        this.fragChunks.push(payload);
        this.fragSize += payload.length;
        if (this.fragSize > MAX_PAYLOAD) {
          this.close(1009, 'message too large');
          return false;
        }
        if (!fin) return true;
        const full = Buffer.concat(this.fragChunks, this.fragSize);
        const op = this.fragOpcode;
        this.fragOpcode = 0;
        this.fragChunks = [];
        this.fragSize = 0;
        return this.deliver(op, full);
      }
      default:
        this.close(1002, 'reserved opcode');
        return false;
    }
  }

  deliver(opcode, payload) {
    if (!this.gotMessage) {
      this.gotMessage = true;
      if (this.idleTimer) { clearTimeout(this.idleTimer); this.idleTimer = null; }
    }
    if (opcode === 0x1) {
      let text;
      try {
        text = utf8Strict.decode(payload);
      } catch (_) {
        this.close(1007, 'invalid utf-8');
        return false;
      }
      handleTextMessage(this, text);
    } else {
      handleBinaryMessage(this, payload);
    }
    return true;
  }
}

// ---------------------------------------------------------- session logic

function generateCode() {
  for (;;) {
    let raw = '';
    for (let i = 0; i < 8; i++) {
      raw += CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)];
    }
    const code = raw.slice(0, 4) + '-' + raw.slice(4);
    if (!sessions.has(code)) return code;
  }
}

function normalizeCode(input) {
  if (typeof input !== 'string') return null;
  let c = input.trim().toUpperCase().replace(/\s+/g, '');
  if (/^[A-Z2-9]{8}$/.test(c)) c = c.slice(0, 4) + '-' + c.slice(4);
  return /^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(c) ? c : null;
}

function cleanInfo(msg) {
  const clean = (v) =>
    typeof v === 'string' ? v.trim().slice(0, 64) : '';
  return { name: clean(msg.name), device: clean(msg.device) };
}

function coercePerms(input, base) {
  const perms = base
    ? { ...base }
    : { view: false, touch: false, files: false, voice: false, clipboard: false };
  if (input && typeof input === 'object') {
    for (const key of Object.keys(perms)) {
      if (typeof input[key] === 'boolean') perms[key] = input[key];
    }
  }
  return perms;
}

function peerOf(conn) {
  const s = conn.session;
  if (!s) return null;
  return conn.role === 'host' ? s.controller : s.host;
}

// Remove a session entirely and detach both connections (sockets stay open,
// so either side can immediately create/join a new session).
function destroySession(session) {
  if (session.timer) clearTimeout(session.timer);
  if (session.graceTimer) clearTimeout(session.graceTimer);
  sessions.delete(session.code);
  for (const conn of [session.host, session.controller]) {
    if (conn && conn.session === session) {
      conn.session = null;
      conn.role = null;
    }
  }
  session.host = null;
  session.controller = null;
}

function expireSession(session) {
  expiredCodes.set(session.code, Date.now());
  audit('expired');
  const host = session.host;
  const controller = session.controller;
  destroySession(session);
  if (host) host.sendText({ t: 'ended', reason: 'expired' });
  if (controller) controller.sendText({ t: 'ended', reason: 'expired' });
}

function newToken() { return crypto.randomBytes(24).toString('hex'); }
function tokenOk(given, expected) {
  if (typeof given !== 'string' || !expected) return false;
  const a = Buffer.from(given), b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function cleanInstance(v) {
  return typeof v === 'string' ? v.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64) : '';
}
function cleanCloseReason(v) {
  return typeof v === 'string' ? v.replace(/[^A-Za-z0-9_:. -]/g, '').slice(0, 48) : '';
}
// Single approve path for WS approve, atomic approve-in-resume and the
// HTTPS fallback. Idempotent: re-approve re-sends the approved state.
function applyApprove(session, permsInput, source) {
  if (!session || !session.controllerToken ||
      (session.state !== 'pending' && session.state !== 'approved')) return false;
  const first = session.state === 'pending';
  session.perms = coercePerms(permsInput);
  session.state = 'approved';
  if (first) audit('approved');
  if (source === 'https') audit('approve_https');
  if (session.host) session.host.sendText({
    t: 'approved', perms: session.perms,
    peer: { name: session.controllerInfo.name, device: session.controllerInfo.device },
  });
  if (session.controller) session.controller.sendText({
    t: 'approved', perms: session.perms,
    peer: { name: session.hostInfo.name, device: session.hostInfo.device },
  });
  return true;
}
// Re-send the current state to a side that just resumed, so its UI lands
// exactly where it was (code / incoming request / waiting / approved).
function sendState(session, role) {
  const conn = role === 'host' ? session.host : session.controller;
  if (!conn) return;
  if (session.state === 'approved') {
    const peerInfo = role === 'host' ? session.controllerInfo : session.hostInfo;
    conn.sendText({ t: 'approved', perms: session.perms, resumed: true,
      peer: { name: peerInfo.name, device: peerInfo.device } });
  } else if (role === 'host' && session.state === 'pending') {
    conn.sendText({ t: 'request', resumed: true,
      name: session.controllerInfo.name, device: session.controllerInfo.device });
  } else if (role === 'host') {
    conn.sendText({ t: 'created', code: session.code, resumed: true,
      expiresAt: new Date(session.expiresAt).toISOString() });
  } else {
    conn.sendText({ t: 'waiting', resumed: true });
  }
}
function armGraceTimer(session) {
  if (session.graceTimer) clearTimeout(session.graceTimer);
  session.graceTimer = setTimeout(() => {
    if (sessions.get(session.code) !== session) return;
    if (session.host && session.controller) return; // both back
    if (session.state === 'waiting' && session.host) return;
    audit('peer_left');
    if (session.state === 'approved') audit('ended');
    const remaining = session.host || session.controller;
    destroySession(session);
    if (remaining) remaining.sendText({ t: 'peer_left' });
  }, RESUME_GRACE_MS);
  if (session.graceTimer.unref) session.graceTimer.unref();
}

function rateLimited(ip) {
  const now = Date.now();
  const list = (joinFailures.get(ip) || []).filter(
    (ts) => now - ts < RATE_LIMIT_WINDOW_MS
  );
  joinFailures.set(ip, list);
  return list.length >= RATE_LIMIT_MAX;
}

function recordJoinFailure(ip) {
  const list = joinFailures.get(ip) || [];
  list.push(Date.now());
  joinFailures.set(ip, list);
}

function handleTextMessage(conn, text) {
  let msg;
  try {
    msg = JSON.parse(text);
  } catch (_) {
    conn.sendError('bad_json');
    return;
  }
  if (!msg || typeof msg.t !== 'string') {
    conn.sendError('bad_json');
    return;
  }

  switch (msg.t) {
    case 'ping': {
      // App-level heartbeat: real data frames keep carrier NAT and
      // proxy idle timers from killing an otherwise quiet session
      // (approve screen). Control-frame pings alone were not enough.
      conn.sendText({ t: 'pong' });
      return;
    }

    case 'create': {
      if (conn.session) return conn.sendError('already_in_session');
      const code = generateCode();
      const session = {
        code,
        host: conn,
        controller: null,
        state: 'waiting', // waiting | pending | approved
        perms: coercePerms(null),
        paused: false,
        expiresAt: Date.now() + CODE_TTL_MS,
        timer: null,
        graceTimer: null,
        hostToken: newToken(),
        controllerToken: null,
        hostInfo: cleanInfo(msg),
        controllerInfo: { name: '', device: '' },
        hostInstance: cleanInstance(msg.instance),
        controllerInstance: '',
      };
      // The code is a join window: if nobody was approved within the TTL,
      // the session dies. An approved session is never cut off by the TTL.
      session.timer = setTimeout(() => {
        if (sessions.get(code) === session && session.state !== 'approved') {
          expireSession(session);
        }
      }, CODE_TTL_MS);
      if (session.timer.unref) session.timer.unref();
      sessions.set(code, session);
      conn.session = session;
      conn.role = 'host';
      conn.instance = session.hostInstance;
      conn.info = cleanInfo(msg);
      audit('created');
      conn.sendText({
        t: 'created',
        code,
        token: session.hostToken,
        expiresAt: new Date(session.expiresAt).toISOString(),
      });
      return;
    }

    case 'join': {
      if (conn.session) return conn.sendError('already_in_session');
      if (rateLimited(conn.ip)) return conn.sendError('rate_limited');
      const code = normalizeCode(msg.code);
      const session = code ? sessions.get(code) : undefined;
      if (!session) {
        recordJoinFailure(conn.ip);
        return conn.sendError(
          code && expiredCodes.has(code) ? 'expired_code' : 'invalid_code'
        );
      }
      if (session.state !== 'approved' && Date.now() > session.expiresAt) {
        expireSession(session);
        recordJoinFailure(conn.ip);
        return conn.sendError('expired_code');
      }
      // Join is only for a waiting session. A pending/approved session
      // whose controller socket dropped must be resumed with its secret
      // token - never re-joined by whoever knows the code (full-audit
      // finding: approved session with offline controller was joinable
      // with no host approval at all).
      if (session.state !== 'waiting' || session.controller) {
        recordJoinFailure(conn.ip);
        return conn.sendError('session_busy');
      }
      session.controller = conn;
      session.state = 'pending';
      session.controllerToken = newToken();
      session.controllerInfo = cleanInfo(msg);
      session.controllerInstance = cleanInstance(msg.instance);
      conn.session = session;
      conn.role = 'controller';
      conn.instance = session.controllerInstance;
      conn.info = session.controllerInfo;
      audit('joined');
      if (session.host) session.host.sendText({
        t: 'request',
        name: conn.info.name,
        device: conn.info.device,
      });
      conn.sendText({ t: 'waiting', token: session.controllerToken });
      return;
    }

    case 'approve': {
      const s = conn.session;
      if (!s || conn.role !== 'host' || !applyApprove(s, msg.perms, 'ws')) {
        audit('approve_invalid', { role: conn.role || 'none',
          state: s ? s.state : 'none' });
        return conn.sendError('invalid_state');
      }
      return;
    }

    case 'reject': {
      const s = conn.session;
      if (!s || conn.role !== 'host' || s.state !== 'pending' || !s.controller) {
        return conn.sendError('invalid_state');
      }
      const controller = s.controller;
      s.controller = null;
      s.controllerToken = null;
      s.controllerInfo = { name: '', device: '' };
      s.state = 'waiting';
      controller.session = null;
      controller.role = null;
      audit('rejected');
      // Host must NOT get 'rejected': its client treated that as
      // session-over and destroyed the waiting session (full-audit
      // finding). Host returns to waiting for another request.
      conn.sendText({ t: 'request_rejected' });
      if (controller) controller.sendText({ t: 'rejected' });
      return;
    }

    case 'perms': {
      const s = conn.session;
      if (!s || conn.role !== 'host') return;
      s.perms = coercePerms(msg.perms, s.perms);
      if (s.controller) s.controller.sendText({ t: 'perms', perms: s.perms });
      return;
    }

    case 'pause': {
      const s = conn.session;
      if (!s || conn.role !== 'host') return;
      s.paused = msg.on === true;
      if (s.controller) s.controller.sendText({ t: 'pause', on: s.paused });
      return;
    }

    case 'end': {
      const s = conn.session;
      if (!s) return;
      const peer = peerOf(conn);
      audit('ended');
      destroySession(s);
      if (peer) peer.sendText({ t: 'ended' });
      return;
    }

    // Controller commands: relayed to the host only when permitted.
    // Text is gated by the clipboard permission, not touch (full-audit
    // finding: text was dropped unless touch was also granted).
    case 'gesture':
    case 'nav': {
      const s = conn.session;
      if (!s || conn.role !== 'controller' || s.state !== 'approved') return;
      if (!s.perms.touch || !s.host) return;
      if (msg.t === 'gesture') {
        const clamp = (v) => Math.min(1, Math.max(0, Number(v) || 0));
        s.host.sendText({ t: 'gesture',
          kind: ['tap', 'long', 'swipe'].includes(msg.kind) ? msg.kind : 'tap',
          x: clamp(msg.x), y: clamp(msg.y), x2: clamp(msg.x2), y2: clamp(msg.y2),
          dur: Math.min(2000, Math.max(0, Number(msg.dur) || 150)) });
      } else if (['back', 'home', 'recents'].includes(msg.action)) {
        s.host.sendText({ t: 'nav', action: msg.action });
      }
      return;
    }
    case 'text': {
      const s = conn.session;
      if (!s || conn.role !== 'controller' || s.state !== 'approved') return;
      if (!s.perms.clipboard || !s.host) return;
      s.host.sendText({ t: 'text',
        text: typeof msg.text === 'string' ? msg.text.slice(0, 2000) : '' });
      return;
    }

    case 'quality': {
      const s = conn.session;
      if (!s || conn.role !== 'controller' || s.state !== 'approved') return;
      if (s.host) s.host.sendText(msg); // always relayed after approval
      return;
    }

    // File transfer signaling: either direction, gated by the files perm.
    case 'file_offer':
    case 'file_accept':
    case 'file_reject':
    case 'file_done': {
      const s = conn.session;
      if (!s || s.state !== 'approved' || !s.perms.files) return;
      const peer = peerOf(conn);
      if (peer) peer.sendText(msg);
      return;
    }

    // Clipboard sync: either direction, gated by the clipboard perm.
    case 'clipboard': {
      const s = conn.session;
      if (!s || s.state !== 'approved' || !s.perms.clipboard) return;
      const peer = peerOf(conn);
      if (peer) peer.sendText(msg);
      return;
    }

    case 'resume': {
      if (conn.session) return conn.sendError('already_in_session');
      const code = normalizeCode(msg.code);
      const session = code ? sessions.get(code) : undefined;
      const role = msg.role === 'host' || msg.role === 'controller' ? msg.role : null;
      const expected = session && role
        ? (role === 'host' ? session.hostToken : session.controllerToken) : null;
      if (!session || !role || !tokenOk(msg.token, expected)) {
        return conn.sendError('resume_failed');
      }
      const instance = cleanInstance(msg.instance);
      const old = role === 'host' ? session.host : session.controller;
      const knownInstance = role === 'host'
        ? session.hostInstance : session.controllerInstance;
      // Competing-instance guard (1.9 live loop: host resumed every
      // ~5s, each resume terminating the previous socket, approve
      // never landing). If a DIFFERENT app instance holds a live,
      // recently-active socket for this role, do not terminate it -
      // tell the newcomer to back off. Same instance (normal socket
      // drop) and stale sockets always win immediately.
      if (old && old !== conn && instance && knownInstance &&
          instance !== knownInstance && !old.closed &&
          Date.now() - old.lastFrameAt < 15000) {
        audit('resume_busy', { role, state: session.state });
        return conn.sendError('resume_busy');
      }
      if (old && old !== conn) {
        old.session = null; old.role = null;
        old.closeReason = 'replaced_by_resume';
        old.terminate();
      }
      if (role === 'host') { session.host = conn; if (instance) session.hostInstance = instance; }
      else { session.controller = conn; if (instance) session.controllerInstance = instance; }
      conn.session = session;
      conn.role = role;
      conn.instance = instance || knownInstance;
      conn.info = role === 'host' ? session.hostInfo : session.controllerInfo;
      audit('resumed', { role, state: session.state,
        lastClose: cleanCloseReason(msg.lastClose) || undefined });
      if (session.host && session.controller && session.graceTimer) {
        clearTimeout(session.graceTimer); session.graceTimer = null;
      }
      // Atomic approve-in-resume: a queued approve rides the resume
      // message itself, so even if this socket dies a second later
      // the session is approved and the next resume replays it.
      const atomicApprove = role === 'host' && msg.approvePerms &&
        applyApprove(session, msg.approvePerms, 'resume');
      if (!atomicApprove) sendState(session, role);
      const peer = peerOf(conn);
      if (peer && !atomicApprove) peer.sendText({ t: 'peer_back' });
      return;
    }

    default:
      // Unknown message types are ignored (forward compatibility).
      return;
  }
}

function handleBinaryMessage(conn, buf) {
  const s = conn.session;
  if (!s || s.state !== 'approved' || buf.length === 0) return;
  const type = buf[0];
  const peer = peerOf(conn);
  if (!peer) return;

  if (type === 1) {
    // Screen frame (JPEG): host -> controller, needs view, not paused.
    if (conn.role !== 'host' || !s.perms.view || s.paused) return;
    // Live video: if the controller's socket is badly backed up, drop
    // frames instead of buffering stale pictures in memory.
    if (peer.socket.writableLength > 6 * 1024 * 1024) return;
    peer.sendBinary(buf);
  } else if (type === 2) {
    // Voice (PCM): either direction, needs voice.
    if (!s.perms.voice) return;
    if (peer.socket.writableLength > 2 * 1024 * 1024) return;
    peer.sendBinary(buf);
  } else if (type === 3) {
    // File chunk: byte 1 = numeric file id, rest = data. Needs files.
    // Never dropped for backpressure — file data must arrive complete.
    if (!s.perms.files || buf.length < 2) return;
    peer.sendBinary(buf);
  }
  // Unknown binary types are dropped.
}

function onConnectionClosed(conn) {
  connections.delete(conn);
  const s = conn.session;
  if (!s) return;
  // Do NOT destroy the session on a dropped socket: the phone may be in
  // Android settings / frozen by the OEM / on a dead NAT binding. Keep
  // the session for RESUME_GRACE_MS; the side resumes with its token.
  audit('offline', { role: conn.role, state: s.state,
    ageSec: Math.floor((Date.now() - (conn.bornAt || Date.now())) / 1000),
    missedPongs: conn.missedPongs, reason: conn.closeReason || 'socket_close' });
  const role = conn.role;
  if (role === 'host' && s.host === conn) s.host = null;
  if (role === 'controller' && s.controller === conn) s.controller = null;
  conn.session = null;
  conn.role = null;
  const peer = role === 'host' ? s.controller : s.host;
  if (peer) peer.sendText({ t: 'peer_offline' });
  armGraceTimer(s);
}

// ------------------------------------------------------------------- HTTP

const LANDING_PAGE = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>مداد — خادم المساعدة عن بعد</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: #0a0a0a; color: #f5ead2;
    font-family: system-ui, "Segoe UI", Tahoma, Arial, sans-serif;
    padding: 24px;
  }
  .card {
    max-width: 520px; width: 100%; text-align: center;
    border: 1px solid #d4af37; border-radius: 20px;
    padding: 48px 32px; background: #111;
    box-shadow: 0 0 60px rgba(212, 175, 55, .15);
  }
  .mark { font-size: 56px; color: #d4af37; line-height: 1; }
  h1 { font-size: 44px; color: #d4af37; margin: 12px 0 4px; letter-spacing: 1px; }
  .sub { color: #cbbd93; font-size: 17px; margin-bottom: 24px; }
  .status {
    display: inline-block; border: 1px solid #d4af37; color: #d4af37;
    border-radius: 999px; padding: 6px 18px; font-size: 15px; margin-bottom: 24px;
  }
  .dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%;
    background: #d4af37; margin-inline-end: 8px; }
  p { color: #a99e80; line-height: 1.9; font-size: 15px; }
  .en { direction: ltr; margin-top: 20px; font-size: 13px; color: #7d7358; }
</style>
</head>
<body>
  <div class="card">
    <div class="mark">✦</div>
    <h1>مداد</h1>
    <div class="sub">خادم الإشارة والترحيل للمساعدة عن بعد</div>
    <div class="status"><span class="dot"></span>الخادم يعمل الآن</div>
    <p>يربط هذا الخادم بين هاتفك وهاتف من يساعدك بكود مؤقت وبموافقتك الصريحة،
    ويُرحّل الشاشة والصوت والملفات مباشرة دون تخزين أي شيء.</p>
    <p class="en">Midad signaling &amp; relay server — relay only, nothing is stored.</p>
  </div>
</body>
</html>`;

function healthReport() {
  const byState = { waiting: 0, pending: 0, approved: 0 };
  for (const s of sessions.values()) byState[s.state] += 1;
  return {
    status: 'ok',
    service: 'midad-server',
    version: '2.0',
    uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
    connections: connections.size,
    sessions: { ...byState, total: sessions.size },
    audit: { ...auditCounts },
    recent: auditLog.slice(-12).map((e) => ({
      event: e.event, agoSec: Math.floor((Date.now() - e.at) / 1000),
      ...(e.role ? { role: e.role, state: e.state, ageSec: e.ageSec,
        missedPongs: e.missedPongs, reason: e.reason,
        lastClose: e.lastClose } : {}),
    })),
  };
}

// HTTPS fallback for the critical host actions. The 1.9 live failure
// was a WebSocket that churned every few seconds so the approve frame
// never landed, while plain HTTPS to this server worked fine. The
// host proves itself with its secret resume token (never the join
// code alone); approve is idempotent, exactly like the WS path.
function handleHttpsAction(req, res, path) {
  let body = '';
  req.on('data', (d) => {
    body += d;
    if (body.length > 16384) req.destroy();
  });
  req.on('end', () => {
    const json = (status, obj) => {
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
      res.end(JSON.stringify(obj));
    };
    let msg;
    try { msg = JSON.parse(body); } catch (_) { return json(400, { error: 'bad_json' }); }
    const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    const ip = forwarded || req.socket.remoteAddress || 'unknown';
    if (rateLimited(ip)) return json(429, { error: 'rate_limited' });
    const code = normalizeCode(msg.code);
    const session = code ? sessions.get(code) : undefined;
    const role = path === '/end' && msg.role === 'controller' ? 'controller' : 'host';
    const expected = session
      ? (role === 'host' ? session.hostToken : session.controllerToken) : null;
    if (!session || !tokenOk(msg.token, expected)) {
      recordJoinFailure(ip);
      return json(403, { error: 'invalid_token' });
    }
    if (path === '/approve') {
      if (!applyApprove(session, msg.perms, 'https')) {
        return json(409, { error: 'invalid_state', state: session.state });
      }
      return json(200, { ok: true, state: 'approved', perms: session.perms });
    }
    if (path === '/reject') {
      if (session.state !== 'pending' || !session.controller) {
        return json(409, { error: 'invalid_state', state: session.state });
      }
      const controller = session.controller;
      session.controller = null;
      session.controllerToken = null;
      session.controllerInfo = { name: '', device: '' };
      session.controllerInstance = '';
      session.state = 'waiting';
      if (controller) {
        controller.session = null; controller.role = null;
        controller.sendText({ t: 'rejected' });
      }
      if (session.host) session.host.sendText({ t: 'request_rejected' });
      audit('rejected');
      return json(200, { ok: true, state: 'waiting' });
    }
    const peer = role === 'host' ? session.controller : session.host;
    audit('ended');
    destroySession(session);
    if (peer) peer.sendText({ t: 'ended' });
    return json(200, { ok: true, state: 'ended' });
  });
}

const server = http.createServer((req, res) => {
  const path = (req.url || '/').split('?')[0];
  if (req.method === 'POST' &&
      (path === '/approve' || path === '/reject' || path === '/end')) {
    return handleHttpsAction(req, res, path);
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'method_not_allowed' }));
    return;
  }
  if (path === '/health') {
    const body = JSON.stringify(healthReport());
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(req.method === 'HEAD' ? undefined : body);
  } else if (path === '/') {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(req.method === 'HEAD' ? undefined : LANDING_PAGE);
  } else {
    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'not_found' }));
  }
});

server.on('upgrade', (req, socket, head) => {
  const key = req.headers['sec-websocket-key'];
  const upgrade = String(req.headers.upgrade || '').toLowerCase();
  if (req.method !== 'GET' || upgrade !== 'websocket' || !key) {
    socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  if (connections.size >= MAX_CONNECTIONS) {
    socket.write('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  const accept = crypto
    .createHash('sha1')
    .update(key + WS_GUID)
    .digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      'Sec-WebSocket-Accept: ' + accept + '\r\n' +
      '\r\n'
  );
  socket.setTimeout(0); // upgraded sockets must not inherit HTTP timeouts
  socket.setNoDelay(true);

  // Behind Render's proxy the real client IP is the first X-Forwarded-For.
  const forwarded = String(req.headers['x-forwarded-for'] || '')
    .split(',')[0]
    .trim();
  const ip = forwarded || socket.remoteAddress || 'unknown';

  const conn = new WSConnection(socket, ip);
  connections.add(conn);
  audit('connected');
  // Greet immediately: the app waits for this hello before sending
  // create/join, so a half-open upgrade can never sit silently with
  // no session code (the 1.3 hang seen on the user's phone).
  conn.sendText({ t: 'hello', service: 'midad-server', version: '2.0' });
  // A connection that never sends create/join is a zombie: close it so
  // the app's watchdog reconnects instead of waiting forever.
  conn.idleTimer = setTimeout(() => {
    if (!conn.gotMessage) conn.close(1001, 'idle_no_message');
  }, 30 * 1000);
  if (conn.idleTimer.unref) conn.idleTimer.unref();
  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    conn.closed = true;
    if (conn.idleTimer) { clearTimeout(conn.idleTimer); conn.idleTimer = null; }
    onConnectionClosed(conn);
  };
  socket.on('data', (chunk) => conn.feed(chunk));
  socket.on('error', cleanup);
  socket.on('close', cleanup);
  // HTTP upgrade sockets are half-open: a peer that vanishes sends FIN,
  // which surfaces as 'end' — without this, 'close' may never fire and
  // the session would hang instead of notifying peer_left.
  socket.on('end', () => {
    cleanup();
    socket.end();
  });
  if (head && head.length) conn.feed(head);
});

server.on('clientError', (err, socket) => {
  if (socket.writable) {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
  } else {
    socket.destroy();
  }
});

// Heartbeat: protocol ping every 30s; a peer that misses a pong is dead
// (mobile networks drop silently) and is terminated so the other side
// gets peer_left instead of hanging forever.
const heartbeat = setInterval(() => {
  for (const conn of connections) {
    if (!conn.alive) {
      conn.missedPongs += 1;
      // Tolerate ~2 minutes of total silence before declaring the
      // peer dead; resume covers longer drops. Terminating sooner
      // was itself a cause of the disconnect/reconnect churn.
      if (conn.missedPongs >= 6) { conn.closeReason = 'heartbeat_timeout'; conn.terminate(); continue; }
    }
    conn.alive = false;
    conn.sendFrame(0x9, Buffer.alloc(0));
  }
}, HEARTBEAT_MS);
heartbeat.unref();

// Periodic housekeeping for rate-limit and expired-code bookkeeping.
const housekeeping = setInterval(() => {
  const now = Date.now();
  for (const [ip, list] of joinFailures) {
    const fresh = list.filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
    if (fresh.length) joinFailures.set(ip, fresh);
    else joinFailures.delete(ip);
  }
  for (const [code, at] of expiredCodes) {
    if (now - at > 30 * 60 * 1000) expiredCodes.delete(code);
  }
}, 60 * 1000);
housekeeping.unref();

function shutdown() {
  for (const conn of connections) conn.terminate();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

server.listen(PORT, '0.0.0.0', () => {
  console.log(`midad-server listening on port ${server.address().port}`);
});
