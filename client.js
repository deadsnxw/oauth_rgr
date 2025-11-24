const net = require('net');
const fs = require('fs');
const {
  pemRead,
  ensureCA,
  rsaEncryptPublic,
  deriveSessionKeys,
  aesGcmEncrypt,
  aesGcmDecrypt,
  randHex,
  verifyServerCertificate,
} = require('./crypto_utils');

const PORT = 8000;
const HOST = '127.0.0.1';

const caPub = pemRead('ca_public.pem');
if (!caPub) {
  console.error('CA public key not found. Start server first to generate CA, or run ensureCA.');
  process.exit(1);
}

const clientRandom = randHex(32);

function sendJson(socket, obj) {
  socket.write(JSON.stringify(obj) + '\n');
}

const socket = net.createConnection({ port: PORT, host: HOST }, () => {
  console.log('[Client] connected to server, starting handshake');

  sendJson(socket, { type: 'ClientHello', clientRandom });
  console.log('[Client] Sent ClientHello');
});

let state = {
  serverRandom: null,
  serverCert: null,
  premaster: null,
  session: null,
};

socket.on('data', (raw) => {
  const parts = raw.toString('utf8').split('\n').filter(Boolean);
  for (const p of parts) {
    let msg;
    try {
      msg = JSON.parse(p);
    } catch (e) {
      console.error('[Client] invalid JSON', p);
      continue;
    }
    handleMessage(msg);
  }
});

function handleMessage(msg) {
  if (msg.type === 'ServerHello') {
    console.log('[Client] Received ServerHello');
    state.serverRandom = msg.serverRandom;
    state.serverCert = msg.certificate;
    const ok = verifyServerCertificate(state.serverCert, caPub);
    if (!ok) {
      console.error('[Client] Certificate verification failed - aborting');
      socket.end();
      return;
    }
    console.log('[Client] Certificate verified with CA public key');

    const premaster = Buffer.from(randHex(48), 'hex');
    state.premaster = premaster;
    const serverPubPem = state.serverCert.publicKeyPem;
    const encrypted = rsaEncryptPublic(serverPubPem, premaster);
    sendJson(socket, { type: 'EncryptedPremaster', encryptedPremaster: encrypted.toString('base64') });
    console.log('[Client] Sent encrypted premaster');
  } else if (msg.type === 'Encrypted') {
    if (!state.session) {
      const { aesKey, iv } = deriveSessionKeys(state.premaster, clientRandom, state.serverRandom);
      state.session = { aesKey, iv };
      try {
        const plain = aesGcmDecrypt(aesKey, iv, msg.data);
        const m = JSON.parse(plain);
        if (m.type === 'ServerFinished') {
          console.log('[Client] Received ServerFinished:', m.note);
          const clientFinished = JSON.stringify({ type: 'ClientFinished', note: 'client ready' });
          const enc = aesGcmEncrypt(aesKey, iv, clientFinished);
          sendJson(socket, { type: 'Encrypted', data: enc });
          console.log('[Client] Sent ClientFinished, handshake should complete soon');
        } else {
          console.log('[Client] Unexpected message before handshake done:', m);
        }
      } catch (e) {
        console.error('[Client] AES decrypt failed before session established', e);
      }
    } else {
      try {
        const plain = aesGcmDecrypt(state.session.aesKey, state.session.iv, msg.data);
        const m = JSON.parse(plain);
        if (m.type === 'ServerAck') {
          console.log('[Client] Handshake complete (server ack). Now we can send application data.');
          const app = aesGcmEncrypt(state.session.aesKey, state.session.iv, JSON.stringify({ type: 'ApplicationData', payload: 'Hello from client over secure channel!' }));
          sendJson(socket, { type: 'Encrypted', data: app });
          console.log('[Client] Sent encrypted application data (chat message)');
        } else if (m.type === 'ApplicationData') {
          console.log('[Client] ApplicationData from server (decrypted):', m.payload);
          console.log('[Client] Closing connection (demo complete).');
          socket.end();
        } else {
          console.log('[Client] Received message:', m);
        }
      } catch (e) {
        console.error('[Client] AES decrypt failed', e);
      }
    }
  } else {
    console.log('[Client] Unknown message type', msg.type);
  }
}

socket.on('end', () => {
  console.log('[Client] disconnected from server');
});

socket.on('error', (err) => {
  console.error('[Client] socket error', err);
});