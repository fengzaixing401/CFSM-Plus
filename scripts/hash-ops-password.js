import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { hashPassword } from '../src/utils/common.js';

// Never read passwords from argv, environment variables or terminal history.
async function readPassword() {
  const input = process.stdin;
  if (!input.isTTY) {
    input.setEncoding('utf8');
    let text = '';
    for await (const chunk of input) {
      text += chunk;
      if (text.length > 514) throw new Error('too long');
    }
    return text.replace(/\r?\n$/, '');
  }
  const silent = new Writable({
    write(_data, _enc, done) {
      done();
    },
  });
  const rl = createInterface({ input, output: silent, terminal: true, historySize: 0 });
  rl.once('SIGINT', () => rl.close());
  try {
    process.stderr.write('独立运维口令（12–512 个字符，不回显）：');
    const password = await rl.question('');
    process.stderr.write('\n请再次输入：');
    if (password !== (await rl.question(''))) throw new Error('mismatch');
    return password;
  } finally {
    rl.close();
    process.stderr.write('\n');
  }
}

try {
  const password = await readPassword();
  if (password.length < 12 || password.length > 512 || /[\r\n]/.test(password)) throw new Error('length');
  console.log(await hashPassword(password));
} catch {
  console.error('未生成校验值：请检查口令长度、换行和两次输入是否一致。');
  process.exitCode = 1;
}
