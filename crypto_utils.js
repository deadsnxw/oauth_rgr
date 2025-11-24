const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.resolve(__dirname, 'tls_sim_data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR);

function pemWrite(filename, data) {
  fs.writeFileSync(path.join(DATA_DIR, filename), data);
}
function pemRead(filename) {
  const p = path.join(DATA_DIR, filename);
  if (!fs.existsSync(p)) return null;
  return fs.readFileSync(p, 'utf8');
}

function genRSAKeyPair(modulusLength = 2048) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKey, privateKey };
}

function ensureCA() {
  const caPub = pemRead('ca_public.pem');
  const caPriv = pemRead('ca_private.pem');
  if (caPub && caPriv) return { publicKey: caPub, privateKey: caPriv };

  const { publicKey, privateKey } = genRSAKeyPair(2048);
  pemWrite('ca_public.pem', publicKey);
  pemWrite('ca_private.pem', privateKey);
  console.log('Generated CA keys in tls_sim_data/');
  return { publicKey, privateKey };
}

function ensureServerKeys() {
  const pub = pemRead('server_public.pem');
  const priv = pemRead('server_private.pem');
  if (pub && priv) return { publicKey: pub, privateKey: priv };

  const { publicKey, privateKey } = genRSAKeyPair(2048);
  pemWrite('server_public.pem', publicKey);
  pemWrite('server_private.pem', privateKey);
  console.log('Generated server keys in tls_sim_data/');
  return { publicKey, privateKey };
}

function createServerCertificate(serverPublicKeyPem, caPrivateKeyPem) {
  const sign = crypto.createSign('sha256');
  sign.update(serverPublicKeyPem);
  sign.end();
  const signature = sign.sign(caPrivateKeyPem, 'base64');

  const cert = {
    type: 'simulated-x509',
    subject: { commonName: 'simulated.local' },
    publicKeyPem: serverPublicKeyPem,
    signatureBase64: signature,
  };
  return cert;
}

function verifyServerCertificate(certObj, caPublicKeyPem) {
  try {
    const verify = crypto.createVerify('sha256');
    verify.update(certObj.publicKeyPem);
    verify.end();
    return verify.verify(caPublicKeyPem, certObj.signatureBase64, 'base64');
  } catch (e) {
    return false;
  }
}

function rsaEncryptPublic(publicKeyPem, buffer) {
  return crypto.publicEncrypt(publicKeyPem, buffer);
}
function rsaDecryptPrivate(privateKeyPem, buffer) {
  return crypto.privateDecrypt(privateKeyPem, buffer);
}

function deriveSessionKeys(premasterBuffer, clientRandom, serverRandom) {
  const salt = Buffer.concat([Buffer.from(clientRandom, 'hex'), Buffer.from(serverRandom, 'hex')]);
  const info = Buffer.from('tls-sim-session');
  const hkdf = (key, salt, info, len) => {
    const prk = crypto.createHmac('sha256', salt).update(key).digest();
    let prev = Buffer.alloc(0);
    const out = [];
    let i = 0;
    while (Buffer.concat(out).length < len) {
      i += 1;
      const hmac = crypto.createHmac('sha256', prk);
      hmac.update(prev);
      hmac.update(info);
      hmac.update(Buffer.from([i]));
      prev = hmac.digest();
      out.push(prev);
    }
    return Buffer.concat(out).slice(0, len);
  };

  const keyMaterial = hkdf(premasterBuffer, salt, info, 44);
  const aesKey = keyMaterial.slice(0, 32);
  const iv = keyMaterial.slice(32, 44);
  return { aesKey, iv };
}

function aesGcmEncrypt(aesKey, iv, plaintext) {
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ct, tag]).toString('base64');
}
function aesGcmDecrypt(aesKey, iv, b64) {
  const buf = Buffer.from(b64, 'base64');
  const tag = buf.slice(buf.length - 16);
  const ct = buf.slice(0, buf.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, iv);
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return pt.toString('utf8');
}

function randHex(len = 32) {
  return crypto.randomBytes(len).toString('hex');
}

module.exports = {
  DATA_DIR,
  ensureCA,
  ensureServerKeys,
  createServerCertificate,
  verifyServerCertificate,
  rsaEncryptPublic,
  rsaDecryptPrivate,
  deriveSessionKeys,
  aesGcmEncrypt,
  aesGcmDecrypt,
  randHex,
  pemRead,
  pemWrite,
};
