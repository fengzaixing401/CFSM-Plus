import ssh2 from 'ssh2';

// ssh2 1.17 occasionally rejects its own generated OpenSSH test key. Only
// regenerate malformed fixture data, never retry an SSH connection or assertion.
export function fixtureKeyPair() {
  for (let attempt = 1; ; attempt++) {
    const pair = ssh2.utils.generateKeyPairSync('ed25519');
    const key = ssh2.utils.parseKey(pair.private);
    if (!(key instanceof Error)) return pair;
    if (key.message !== 'Malformed OpenSSH private key' || attempt === 3) throw key;
  }
}
