// ssh2's test key generator can drop a genuine leading zero from an Ed25519
// public key. Discard only this malformed fixture. Import and authentication
// still exercise the unmodified client with a freshly generated key.
import ssh2 from '../../vendor/ssh2.cjs';

export function testEd25519Key(options) {
  for (let attempt=0; attempt<8; attempt++) {
    const pair=ssh2.utils.generateKeyPairSync('ed25519',options);
    const wire=Buffer.from(pair.public.split(' ')[1],'base64');
    const algorithmLength=wire.readUInt32BE(0);
    const keyLength=wire.readUInt32BE(4+algorithmLength);
    if (keyLength===32 && wire.length===8+algorithmLength+keyLength) return pair;
  }
  throw new Error('Could not generate a well-formed Ed25519 test key');
}
