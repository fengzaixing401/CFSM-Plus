import { mcpList, withMcpSftp } from 'cloudssh/src/worker/mcp-sftp.ts';
import {
  SSH_FXF_CREAT, SSH_FXF_EXCL, SSH_FXF_READ, SSH_FXF_WRITE, SSH_FXP_STATUS,
  SSH_FX_EOF, SSH_FX_NO_SUCH_FILE, SSH_FX_OK, SSH_S_IFDIR, SSH_S_IFMT, SSH_S_IFREG,
} from 'cloudssh/src/ssh/sftp-types.ts';

import { CHUNK, LIMIT } from '../shared/fileLimits.js';
const encoder = new TextEncoder();

// Only locally generated codes may cross the WebSocket. Never expose remote
// status messages, which can include file contents, paths or control codes.
export class FileError extends Error {}

function validName(name) {
  return typeof name === 'string' && name.length > 0 && name !== '.' && name !== '..' &&
    !/[/\\\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069\ufeff\ufffd\ud800-\udfff]/u.test(name) &&
    encoder.encode(name).length <= 255;
}

function kind(mode) {
  switch (mode & SSH_S_IFMT) {
    case SSH_S_IFDIR: return 'dir';
    case SSH_S_IFREG: return 'file';
    default: return 'blocked';
  }
}

function validSize(size) {
  return Number.isSafeInteger(size) && size >= 0 && size <= LIMIT;
}

// SFTP paths are relative to the account's initial directory. Check every
// component, not just the final name. Remote ACLs/chroot remain authoritative.
async function resolve(sftp, parts, type) {
  let path = '.';
  let size;
  for (let i = 0; i < parts.length; i++) {
    path += '/' + parts[i];
    const last = i === parts.length - 1;
    const response = await sftp.lstat(path);
    if (last && type === 'upload') {
      if (response[0] !== SSH_FXP_STATUS) throw new FileError('exists');
      if (sftp.parseStatusResponse(response).code !== SSH_FX_NO_SUCH_FILE) throw new FileError('denied');
    } else {
      if (response[0] === SSH_FXP_STATUS) throw new FileError('denied');
      const attrs = sftp.parseAttrsResponse(response);
      const expected = last && type === 'download' ? 'file' : 'dir';
      if (kind(attrs.permissions) !== expected) throw new FileError('blocked');
      size = attrs.size;
    }
  }
  return { path, size };
}

async function download(sftp, handle, size, io) {
  io.send({ type: 'download', size });
  let bytes = 0;
  while (bytes < size) {
    const length = Math.min(CHUNK, size - bytes);
    const response = await sftp.readFile(handle, bytes, length);
    if (response[0] === SSH_FXP_STATUS) throw new FileError('changed');
    const block = sftp.parseDataResponse(response);
    if (!block.length || block.length > length) throw new FileError('changed');
    bytes += block.length;
    await io.exchange(block, bytes);
  }
  const end = await sftp.readFile(handle, bytes, 1);
  if (end[0] !== SSH_FXP_STATUS || sftp.parseStatusResponse(end).code !== SSH_FX_EOF)
    throw new FileError('changed');
}

async function upload(sftp, handle, size, io) {
  let bytes = 0;
  while (bytes < size) {
    const block = await io.exchange({ type: 'ack', bytes }, Math.min(CHUNK, size - bytes));
    const result = sftp.parseStatusResponse(await sftp.writeFile(handle, bytes, block));
    if (result.code !== SSH_FX_OK) throw new FileError('write_failed');
    bytes += block.length;
  }
}

export async function transfer(session, msg, io) {
  const { type, path } = msg;
  if (typeof path !== 'string' || encoder.encode(path).length > 4094) throw new FileError('invalid_path');
  const parts = type === 'list' && path === '' ? [] : path.split('/');
  if (parts.length > 64 || !parts.every(validName)) throw new FileError('invalid_path');
  const writing = type === 'upload';
  if (writing && msg.confirmed !== true) throw new FileError('confirmation_required');
  if (writing && !validSize(msg.size)) throw new FileError('size_limit');

  return withMcpSftp(session, async (sftp) => {
    const target = await resolve(sftp, parts, type);
    await io.check(); // recheck after remote path lookups, immediately before opening
    if (type === 'list') {
      // The pinned client decodes each filename separately. Its default decoder
      // strips a leading BOM, aliasing two distinct names. Preserve it so the
      // validator can reject it; fail closed if the dependency changes shape.
      if (!(sftp.textDecoder instanceof TextDecoder)) throw new Error('incompatible_sftp');
      sftp.textDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
      const { entries, truncated } = await mcpList(sftp, target.path, 500);
      const safe = entries.filter((item) => validName(item.name));
      return {
        type, path, truncated: truncated || safe.length !== entries.length,
        entries: safe.map(({ name, size, permissions, mtime }) => ({ name, kind: kind(permissions), size, mtime })),
      };
    }
    const size = writing ? msg.size : target.size;
    if (!validSize(size)) throw new FileError('size_limit');
    // The existence check is for feedback only: EXCL is the actual overwrite guard.
    const flags = writing ? SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL : SSH_FXF_READ;
    const opened = await sftp.openFile(target.path, flags, writing ? 0o600 : undefined);
    if (opened[0] === SSH_FXP_STATUS) throw new FileError('open_failed');
    const handle = sftp.parseHandleResponse(opened);
    try {
      if (writing) await upload(sftp, handle, size, io);
      else await download(sftp, handle, size, io);
    } finally {
      await sftp.closeHandle(handle);
    }
    return { type: 'done', bytes: size };
  });
}
