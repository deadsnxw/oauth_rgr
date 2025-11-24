const net = require('net');
const {
  ensureCA,
  ensureServerKeys,
  createServerCertificate,
  rsaDecryptPrivate,
  deriveSessionKeys,
  aesGcmDecrypt,
  aesGcmEncrypt,
  randHex,
  pemRead,
} = require('./crypto_utils');

const PORT = 8000;
const CA = ensureCA();
const SERVER_KEYS = ensureServerKeys();

const serverCert = createServerCertificate(SERVER_KEYS.publicKey, CA.privateKey);

function sendJson(socket, obj) {
  socket.write(JSON.stringify(obj) + '\n');
}

const server = net.createServer((socket) => {
  console.log('[Server] client connected', socket.remoteAddress, socket.remotePort);

  const state = {
    clientRandom: null,
    serverRandom: randHex(32),
    premaster: null,
    session: null,
    handshakeDone: false,
  };

  socket.on('data', (raw) => {
    const parts = raw.toString('utf8').split('\n').filter(Boolean);
    for (const p of parts) {
      let msg;
      try {
        msg = JSON.parse(p);
      } catch (e) {
        console.error('[Server] invalid JSON', p);
        continue;
      }
      handleMessage(msg);
    }
  });

  function handleMessage(msg) {
    if (msg.type === 'ClientHello') {
      console.log('[Server] Received ClientHello');
      state.clientRandom = msg.clientRandom;
      sendJson(socket, {
        type: 'ServerHello',
        serverRandom: state.serverRandom,
        certificate: serverCert,
      });
      console.log('[Server] Sent ServerHello with certificate');
    } else if (msg.type === 'EncryptedPremaster') {
      const encrypted = Buffer.from(msg.encryptedPremaster, 'base64');
      try {
        const premasterBuffer = rsaDecryptPrivate(SERVER_KEYS.privateKey, encrypted);
        state.premaster = premasterBuffer;
        console.log('[Server] Decrypted premaster (length bytes):', premasterBuffer.length);
        const { aesKey, iv } = deriveSessionKeys(state.premaster, state.clientRandom, state.serverRandom);
        state.session = { aesKey, iv };
        const finishedPlain = JSON.stringify({ type: 'ServerFinished', note: 'server ready' });
        const enc = aesGcmEncrypt(aesKey, iv, finishedPlain);
        sendJson(socket, { type: 'Encrypted', data: enc });
        console.log('[Server] Sent Encrypted ServerFinished');
      } catch (e) {
        console.error('[Server] Failed to decrypt premaster', e);
        socket.end();
      }
    } else if (msg.type === 'Encrypted') {
      if (!state.session) {
        console.error('[Server] Got Encrypted but session not established');
        socket.end();
        return;
      }
      try {
        const plain = aesGcmDecrypt(state.session.aesKey, state.session.iv, msg.data);
        const m = JSON.parse(plain);
        if (m.type === 'ClientFinished') {
          console.log('[Server] Received ClientFinished, handshake done.');
          state.handshakeDone = true;
          const ack = aesGcmEncrypt(state.session.aesKey, state.session.iv, JSON.stringify({ type: 'ServerAck', note: 'handshake complete' }));
          sendJson(socket, { type: 'Encrypted', data: ack });
        } else if (m.type === 'ApplicationData') {
          console.log('[Server] ApplicationData from client:', m.payload);
          const reply = aesGcmEncrypt(state.session.aesKey, state.session.iv, JSON.stringify({ type: 'ApplicationData', payload: `Server echo: ${m.payload}` }));
          sendJson(socket, { type: 'Encrypted', data: reply });
        } else {
          console.log('[Server] Unknown decrypted message:', m);
        }
      } catch (e) {
        console.error('[Server] AES decrypt failed', e);
      }
    } else {
      console.log('[Server] Unknown message type', msg.type);
    }
  }

  socket.on('close', () => {
    console.log('[Server] client disconnected');
  });

  socket.on('error', (err) => {
    console.error('[Server] socket error', err);
  });
});

server.listen(PORT, () => {
  console.log(`[Server] listening on port ${PORT}`);
  console.log(`[Server] CA public is available at tls_sim_data/ca_public.pem`);
});