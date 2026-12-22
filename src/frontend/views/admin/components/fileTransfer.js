import { CHUNK, LIMIT } from '../../../../shared/fileLimits.js';

const validSize = (size) => Number.isSafeInteger(size) && size >= 0 && size <= LIMIT;

// Only the in-flight transfer owns the Blob / download blocks. Replacing the
// connection discards them, including any pending asynchronous Blob reads.
export function createTransfer(send, progress) {
  let current;
  function cancel() {
    current = null;
  }
  function upload(path, file) {
    if (current || !validSize(file.size)) throw new Error('invalid_upload');
    current = { file, bytes: 0, size: file.size };
    progress(0, file.size);
    send({ type: 'upload', path, size: file.size, confirmed: true });
  }
  function download(path) {
    if (current) throw new Error('busy');
    current = { bytes: 0 };
    send({ type: 'download', path });
  }
  async function receive(msg) {
    const op = current;
    if (!op || op.reading) throw new Error('unexpected_data');
    if (msg.type === 'done' && op.bytes === op.size && msg.bytes === op.size) {
      cancel();
      progress(op.size, op.size);
      return op.file
        ? { type: 'uploaded' }
        : { type: 'downloaded', blob: new Blob([op.buffer], { type: 'application/octet-stream' }) };
    }
    if (op.file) {
      if (msg.type !== 'ack' || msg.bytes !== op.bytes || op.bytes >= op.size) throw new Error('invalid_ack');
      progress(op.bytes, op.size);
      op.reading = true;
      const end = Math.min(op.bytes + CHUNK, op.size);
      const block = await op.file.slice(op.bytes, end).arrayBuffer();
      if (current !== op) return;
      if (block.byteLength !== end - op.bytes) throw new Error('file_changed');
      op.reading = false;
      op.bytes = end;
      send(block);
    } else if (msg.type === 'download' && op.size === undefined && validSize(msg.size)) {
      op.size = msg.size;
      // Short reads must not retain an unbounded number of tiny ArrayBuffers.
      op.buffer = new Uint8Array(op.size);
      progress(0, op.size);
    } else if (msg instanceof ArrayBuffer && op.size !== undefined && msg.byteLength > 0 &&
        msg.byteLength <= CHUNK && op.bytes + msg.byteLength <= op.size) {
      op.buffer.set(new Uint8Array(msg), op.bytes);
      op.bytes += msg.byteLength;
      progress(op.bytes, op.size);
      send({ type: 'ack', bytes: op.bytes });
    } else {
      throw new Error('invalid_download');
    }
  }
  return { upload, download, receive, cancel };
}
