// Cloudflare-specific adapters stay outside the portable monitor entry point.
import { connect } from 'cloudflare:sockets';
import { SSHSession } from 'cloudssh/src/worker/ssh-session.ts';
import { OpsTerminal as BaseTerminal } from './durable/OpsTerminal.js';
import { fileBridge } from './ops/files.js';
import monitor from './index.js';
import { singleCron } from './singleCron.js';

export { MetricsBroadcaster } from './index.js';
export default {
  fetch: monitor.fetch,
  scheduled: singleCron(monitor.scheduled),
};

export class OpsTerminal extends BaseTerminal {
  fileBridge = fileBridge;
  connect = connect;
  SSHSession = SSHSession;
}
