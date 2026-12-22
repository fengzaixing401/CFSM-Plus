// Cloudflare-specific adapters stay outside the portable monitor entry point.
import { connect } from 'cloudflare:sockets';
import { SSHSession } from 'cloudssh/src/worker/ssh-session.ts';
import { OpsTerminal as BaseTerminal } from './durable/OpsTerminal.js';
import { fileBridge } from './ops/files.js';

export { default, MetricsBroadcaster } from './index.js';

export class OpsTerminal extends BaseTerminal {
  fileBridge = fileBridge;
  connect = connect;
  SSHSession = SSHSession;
}
