// Known-answer tests of the primitives written out in this folder.

import crypto from 'node:crypto';

import { fixture, assert, fromHex, hex, utf8 } from './bytes.mjs';
import { hchacha20, hkdfExpand, hkdfExtract, pad, unpad, xchachaOpen, xchachaSeal } from './ciphers.mjs';
import { crockford } from './codes.mjs';
import { ed25519PublicFromSeed, x25519PublicFromPrivate } from './curves.mjs';
import { openBlob, sealBlob } from './hpke.mjs';

export function selfTest() {
  // draft-irtf-cfrg-xchacha-03 §2.2.1
  const hKey = fromHex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
  const hNonce = fromHex('000000090000004a0000000031415927');
  assert(
    hex(hchacha20(hKey, hNonce)) === '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc',
    'HChaCha20 KAT',
  );

  // draft-irtf-cfrg-xchacha-03 §A.3.1
  const sealed = xchachaSeal(
    fromHex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'),
    fromHex('404142434445464748494a4b4c4d4e4f5051525354555657'),
    fromHex('50515253c0c1c2c3c4c5c6c7'),
    utf8("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."),
  );
  assert(hex(sealed).startsWith('bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb'), 'XChaCha20-Poly1305 KAT ciphertext');
  assert(hex(sealed).endsWith('c0875924c1c7987947deafd8780acf49'), 'XChaCha20-Poly1305 KAT tag');

  // RFC 5869 test case 1 (manual extract + expand)
  const prk = hkdfExtract(fromHex('000102030405060708090a0b0c'), Buffer.alloc(22, 0x0b));
  assert(
    hex(hkdfExpand(prk, fromHex('f0f1f2f3f4f5f6f7f8f9'), 42)) ===
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
    'HKDF KAT',
  );

  // RFC 8032 §7.1 test 1
  const seed = fromHex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  assert(hex(ed25519PublicFromSeed(seed)) === 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'Ed25519 KAT');

  // RFC 7748 §6.1 (Alice's key pair)
  assert(
    hex(x25519PublicFromPrivate(fromHex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'))) ===
      '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
    'X25519 KAT',
  );

  // RFC 9106 §5.3 Argon2id (exercises node:crypto directly, with secret and associated data)
  const tag = crypto.argon2Sync('argon2id', {
    message: Buffer.alloc(32, 1), nonce: Buffer.alloc(16, 2), secret: Buffer.alloc(8, 3),
    associatedData: Buffer.alloc(12, 4), parallelism: 4, tagLength: 32, memory: 32, passes: 3,
  });
  assert(hex(tag) === '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659', 'Argon2id KAT');

  // Crockford: 'f' (0x66) -> bits 01100 110 -> "CR"
  assert(crockford(utf8('f')) === 'CR', 'Crockford base32');

  // Round trips
  const k = fixture('selftest-key', 32);
  const n = fixture('selftest-nonce', 24);
  assert(hex(xchachaOpen(k, n, utf8('ad'), xchachaSeal(k, n, utf8('ad'), utf8('hello')))) === hex(utf8('hello')), 'XChaCha round trip');
  const recipient = fixture('selftest-recipient', 32);
  const blob = sealBlob(x25519PublicFromPrivate(recipient), utf8('info'), utf8('aad'), utf8('hi'), fixture('selftest-ikm', 32));
  assert(openBlob(recipient, utf8('info'), utf8('aad'), blob).toString() === 'hi', 'HPKE round trip');
  assert(hex(unpad(pad(utf8('x')))) === hex(utf8('x')) && pad(Buffer.alloc(255)).length === 256 && pad(Buffer.alloc(256)).length === 512, 'padding');
}
