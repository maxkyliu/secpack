import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  classifyGroup,
  parseNegotiatedGroup,
  opensslSupportsPqc,
} from '../src/checks/pqc.js';

test('classifyGroup distinguishes PQC hybrids from classical', () => {
  assert.equal(classifyGroup('X25519MLKEM768'), 'pqc');
  assert.equal(classifyGroup('X25519Kyber768Draft00'), 'pqc');
  assert.equal(classifyGroup('X25519'), 'classical');
  assert.equal(classifyGroup('secp256r1'), 'classical');
  assert.equal(classifyGroup(''), null);
  assert.equal(classifyGroup(undefined), null);
});

test('parseNegotiatedGroup reads new and old openssl formats', () => {
  assert.equal(
    parseNegotiatedGroup('...\nNegotiated TLS1.3 group: X25519MLKEM768\n...'),
    'X25519MLKEM768'
  );
  // Older openssl (3.0): only "Server Temp Key"
  assert.equal(
    parseNegotiatedGroup('Server Temp Key: X25519, 253 bits\n'),
    'X25519'
  );
  assert.equal(parseNegotiatedGroup('no group here'), '');
});

test('opensslSupportsPqc detects PQC groups in the group list', () => {
  assert.equal(opensslSupportsPqc('X25519\nX25519MLKEM768\nsecp256r1'), true);
  assert.equal(opensslSupportsPqc('X25519\nsecp256r1\nffdhe2048'), false);
  assert.equal(opensslSupportsPqc(''), false);
});
