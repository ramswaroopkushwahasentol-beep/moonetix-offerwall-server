const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');
const admin = require('firebase-admin');

const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const APP_ID = process.env.MOONETIX_APP_ID;
const LINK_SALT = process.env.MOONETIX_LINK_SALT;
const POSTBACK_KEY = process.env.MOONETIX_POSTBACK_KEY;
const PORT = process.env.PORT || 10000;

// Firebase Admin initialization
const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});
const db = admin.firestore();

function verifyInitData(initData) {
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash) return null;
  params.delete('hash');
  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');
  const secretKey = crypto.createHmac('sha256', 'WebAppData').update(BOT_TOKEN).digest();
  const calculatedHash = crypto.createHmac('sha256', secretKey).update(dataCheckString).digest('hex');
  if (calculatedHash !== hash) return null;
  return JSON.parse(params.get('user'));
}

function signOfferwallLink(userId) {
  const hash = crypto.createHmac('sha256', LINK_SALT).update(String(userId)).digest('hex');
  return `https://wall.moonetix.com/${APP_ID}?user_id=${encodeURIComponent(userId)}&hash=${hash}`;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  // Offerwall link endpoint
  if (req.method === 'POST' && url.pathname === '/api/offerwall-link') {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      const params = new URLSearchParams(body);
      const initData = params.get('initData');
      const user = verifyInitData(initData);
      if (!user) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid initData' }));
        return;
      }
      const link = signOfferwallLink(user.id);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ url: link }));
    });
    return;
  }

  // Postback endpoint
  if (url.pathname === '/moonetix/postback') {
    const userId = url.searchParams.get('user');
    const tx = url.searchParams.get('tx');
    const reward = Number(url.searchParams.get('reward') || 0);
    const status = Number(url.searchParams.get('status') || 0);
    const hash = url.searchParams.get('hash') || '';

    const expected = crypto.createHmac('sha256', POSTBACK_KEY)
      .update(`${tx}:${userId}:${reward}:${status}`)
      .digest('hex');

    const given = Buffer.from(hash);
    const wanted = Buffer.from(expected);
    if (given.length !== wanted.length || !crypto.timingSafeEqual(given, wanted)) {
      res.writeHead(403);
      res.end('bad hash');
      return;
    }

    (async () => {
      try {
        const userRef = db.collection('users').doc(String(userId));
        const txRef = db.collection('moonetix_tx').doc(tx);

        await db.runTransaction(async (transaction) => {
          const txDoc = await transaction.get(txRef);
          const userDoc = await transaction.get(userRef);

          if (!userDoc.exists) return;

          if (status === 1) {
            if (txDoc.exists && (txDoc.data().status === 1 || txDoc.data().status === 2)) {
              return; // already processed
            }
            transaction.set(txRef, { userId: String(userId), reward, status: 1, at: admin.firestore.FieldValue.serverTimestamp() });
            transaction.update(userRef, { coins: admin.firestore.FieldValue.increment(reward) });
          } else if (status === 2) {
            if (!txDoc.exists || txDoc.data().status !== 1) {
              return; // nothing to reverse
            }
            transaction.update(txRef, { status: 2, at: admin.firestore.FieldValue.serverTimestamp() });
            transaction.update(userRef, { coins: admin.firestore.FieldValue.increment(-reward) });
          }
        });
        res.writeHead(200);
        res.end('ok');
      } catch (err) {
        console.error('Postback error:', err);
        res.writeHead(200);
        res.end('ok');
      }
    })();
    return;
  }

  if (url.pathname === '/' || url.pathname === '/health') {
    res.writeHead(200);
    res.end('Offerwall server is live');
    return;
  }

  res.writeHead(404);
  res.end('not found');
});

server.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
