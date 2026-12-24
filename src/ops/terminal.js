import ipaddr from 'ipaddr.js';

const MAX_PENDING = 1024 * 1024;

// A1 deliberately accepts literal public IPv4 only. Never resolve a browser-
// supplied hostname or infer an SSH target from the address of a reporting agent.
export function validAddress({ host, port, username }) {
  return (
    typeof host === 'string' &&
    ipaddr.IPv4.isValidFourPartDecimal(host) &&
    ipaddr.parse(host).toString() === host &&
    ipaddr.parse(host).range() === 'unicast' &&
    Number.isInteger(port) &&
    port > 0 &&
    port <= 65535 &&
    port !== 25 &&
    typeof username === 'string' &&
    /^[a-zA-Z0-9_.@-]{1,64}$/.test(username)
  );
}

export function validTarget(target) {
  const { fingerprint } = target;
  return (
    validAddress(target) &&
    typeof fingerprint === 'string' &&
    /^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint)
  );
}

const size = (n) => Number.isInteger(n) && n > 0 && n <= 1000;

// The caller chooses the channel type. Never spread browser-controlled properties
// into the connection config or the upstream session options.
export function pinnedSession(SSHSession, client, socket, target, auth, shell) {
  if (!validTarget(target)) throw new Error('invalid_target');
  return createSession(SSHSession, client, socket, target, auth, shell, false);
}

// Only enrollment can request first-use learning, and never for a known pin.
export function enrollmentSession(SSHSession, client, socket, target, auth) {
  if (target.fingerprint) return pinnedSession(SSHSession, client, socket, target, auth);
  if (!validAddress(target)) throw new Error('invalid_target');
  return createSession(SSHSession, client, socket, target, auth, null, true);
}

function createSession(SSHSession, client, socket, target, auth, shell, learn) {
  return new SSHSession(
    client,
    socket,
    {
      host: target.host,
      port: target.port,
      username: target.username,
      expectedFingerprint: target.fingerprint,
      authMethod: auth.method,
      password: auth.method === 'password' ? auth.credential : '',
      privateKey: auth.method === 'publickey' ? auth.credential : undefined,
      cols: shell?.cols,
      rows: shell?.rows,
    },
    false,
    undefined,
    undefined,
    undefined,
    undefined,
    {
      openShellOnAuth: Boolean(shell),
      allowHostKeyMutation: learn,
      allowKeyboardInteractive: false,
      idleTimeoutMs: 0,
    }
  );
}

// No generic string forwarding: the upstream session accepts additional Agent,
// SFTP and sharing commands which are not part of this terminal's protocol.
export function terminalBridge(ws, target, connect, SSHSession, onClose = () => {}) {
  if (!validTarget(target)) throw new Error('invalid_target');
  let session,
    socket,
    ended = false,
    ready = false,
    received = 0,
    acknowledged = 0,
    flow;
  let lastInput = Date.now();
  const deadline = setTimeout(() => close('connect_timeout'), 15000);
  const idle = setInterval(() => {
    if (Date.now() - lastInput >= 900000) close('idle_timeout');
  }, 5000);

  function close(reason = 'closed') {
    if (ended) return;
    ended = true;
    clearTimeout(deadline);
    clearInterval(idle);
    try {
      session?.close(true);
    } catch {
      /* peer already closed */
    }
    if (!session && socket)
      void Promise.resolve()
        .then(() => socket.close())
        .catch(() => {});
    try {
      ws.close(1000, reason);
    } catch {
      /* peer already closed */
    }
    onClose(reason);
  }

  const client = {
    get readyState() {
      return ws.readyState;
    },
    close: () => close(),
    send(data) {
      if (ended) return;
      if (typeof data !== 'string') {
        received += data.byteLength;
        if (received - acknowledged > MAX_PENDING) return close('output_limit');
        return ws.send(data);
      }
      const { type, event, id } = JSON.parse(data);
      if (type === 'terminal_output_flow') flow = id;
      else if (type === 'status' && event === 'shell_ready') {
        ready = true;
        clearTimeout(deadline);
      } else if (type !== 'error') return;
      // Never relay remote banners, server error strings or upstream diagnostics.
      ws.send(JSON.stringify({ type, event, id }));
      if (type === 'error') close(['host_key_changed', 'host_key_invalid'].includes(event) ? event : 'ssh_failed');
    },
  };

  async function receive(data) {
    if (ended) return;
    try {
      if (data instanceof ArrayBuffer) {
        if (!ready || !data.byteLength || data.byteLength > 65536) return close('bad_input');
        // Pinned CloudSSH tracks pending writes here. Fail closed on incompatible updates.
        if (
          !Number.isSafeInteger(session.channelDataQueueBytes) ||
          session.channelDataQueueBytes + data.byteLength > MAX_PENDING
        ) {
          return close('input_limit');
        }
        lastInput = Date.now();
        return await session.handleWebSocketMessage(data);
      }
      if (typeof data !== 'string' || data.length > 65536) return close('bad_frame');
      const { type, method, credential, rows, cols, id, bytes } = JSON.parse(data);
      if (
        !session &&
        type === 'auth' &&
        ['password', 'publickey'].includes(method) &&
        typeof credential === 'string' &&
        credential.length &&
        size(cols) &&
        size(rows)
      ) {
        socket = connect({ hostname: target.host, port: target.port });
        socket.closed?.catch(() => close('remote_closed'));
        session = pinnedSession(SSHSession, client, socket, target, { method, credential }, { cols, rows });
        return await session.startHandshake();
      }
      if (ready && type === 'resize' && size(cols) && size(rows)) {
        return await session.handleWebSocketMessage(JSON.stringify({ type, cols, rows }));
      }
      if (
        session &&
        type === 'terminal_output_ack' &&
        flow &&
        id === flow &&
        Number.isSafeInteger(bytes) &&
        bytes > acknowledged &&
        bytes <= received
      ) {
        acknowledged = bytes;
        return await session.handleWebSocketMessage(JSON.stringify({ type, id, bytes }));
      }
      close('bad_frame');
    } catch {
      close('connection_failed');
    }
  }
  return { receive, close };
}
