import express from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { GoogleGenAI } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

const UPLOADS_DIR = path.resolve(__dirname, 'uploads');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

app.use(express.json({ limit: '12mb' }));

// Security headers
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Prevent exposing server, config, cache, or dotfiles directly
app.use((req, res, next) => {
  const reqPath = req.path.toLowerCase();
  if (
    reqPath === '/server.js' ||
    reqPath === '/package.json' ||
    reqPath === '/package-lock.json' ||
    reqPath === '/metadata.json' ||
    reqPath === '/bun.lock' ||
    reqPath.startsWith('/node_modules') ||
    reqPath.startsWith('/.')
  ) {
    return res.status(404).send('Not found');
  }
  next();
});

/* ===================== GEMINI CLIENT (SERVER-ONLY) ===================== */
function getGeminiClient() {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

/* ===================== ADMIN AUTH (SERVER-SIDE) ===================== */
let claimedAdminCred = null; // { salt: string, hashHex: string }
const adminSessions = new Map(); // token -> { expiresAt: number }
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

function hasEnvAdminPassword() {
  return Boolean(process.env.ADMIN_PASSWORD && process.env.ADMIN_PASSWORD.trim().length > 0);
}

function hashPassword(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (err, derivedKey) => {
      if (err) return reject(err);
      resolve(derivedKey.toString('hex'));
    });
  });
}

function safeEqualString(a, b) {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createSessionToken() {
  const token = crypto.randomBytes(32).toString('hex');
  adminSessions.set(token, { expiresAt: Date.now() + SESSION_TTL_MS });
  return token;
}

function requireAdminAuth(req, res, next) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required.' });
  }
  const token = header.slice('Bearer '.length).trim();
  const session = adminSessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    adminSessions.delete(token);
    return res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
  req.adminToken = token;
  next();
}

app.get('/api/admin/status', (req, res) => {
  const configured = hasEnvAdminPassword() || Boolean(claimedAdminCred);
  res.json({
    configured,
    needsSetup: !configured,
  });
});

app.post('/api/admin/setup', async (req, res) => {
  try {
    if (hasEnvAdminPassword() || claimedAdminCred) {
      return res.status(409).json({ error: 'Admin password is already configured.' });
    }
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (password.length < 6 || password.length > 128) {
      return res.status(400).json({ error: 'Password must be between 6 and 128 characters.' });
    }
    const salt = crypto.randomBytes(16).toString('hex');
    const hashHex = await hashPassword(password, salt);
    claimedAdminCred = { salt, hashHex };
    const token = createSessionToken();
    return res.status(201).json({ token });
  } catch (err) {
    console.error('Admin setup failed:', err);
    return res.status(500).json({ error: 'Failed to set admin password.' });
  }
});

app.post('/api/admin/login', async (req, res) => {
  try {
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!password) {
      return res.status(400).json({ error: 'Password is required.' });
    }

    if (hasEnvAdminPassword()) {
      const envPass = process.env.ADMIN_PASSWORD.trim();
      const digestA = crypto.createHash('sha256').update(password).digest('hex');
      const digestB = crypto.createHash('sha256').update(envPass).digest('hex');
      if (!safeEqualString(digestA, digestB)) {
        return res.status(401).json({ error: 'Wrong password. Try again.' });
      }
      const token = createSessionToken();
      return res.json({ token });
    }

    if (!claimedAdminCred) {
      return res.status(409).json({ error: 'Admin password is not set yet. Please set one first.', needsSetup: true });
    }

    const candidateHex = await hashPassword(password, claimedAdminCred.salt);
    if (!safeEqualString(candidateHex, claimedAdminCred.hashHex)) {
      return res.status(401).json({ error: 'Wrong password. Try again.' });
    }

    const token = createSessionToken();
    return res.json({ token });
  } catch (err) {
    console.error('Admin login error:', err);
    return res.status(500).json({ error: 'Login failed.' });
  }
});

app.post('/api/admin/logout', requireAdminAuth, (req, res) => {
  adminSessions.delete(req.adminToken);
  res.json({ ok: true });
});

/* ===================== PUBLIC RUNTIME CONFIG ===================== */
app.get('/api/config', (req, res) => {
  const googleMapsApiKey =
    process.env.GOOGLE_MAPS_API_KEY ||
    process.env.VITE_GOOGLE_MAPS_API_KEY ||
    '';
  res.json({
    googleMapsApiKey,
    mapsAvailable: Boolean(googleMapsApiKey),
  });
});

/* ===================== GALLERY STORE & IMAGE UPLOADS ===================== */
const defaultGalleryItems = [
  {
    id: 'default-1',
    title: 'Wooden Almirah',
    category: 'Almirah',
    tagKey: 'g_tag_almirah',
    url: 'https://customer-assets.emergentagent.com/job_builder-hub-442/artifacts/42gdqpn7_IMG-20260422-WA0007.jpg',
    createdAt: 'Featured Work',
    isCustom: false,
  },
  {
    id: 'default-2',
    title: 'Loft Storage Cabinets',
    category: 'Loft Storage',
    tagKey: 'g_tag_loft',
    url: 'https://customer-assets.emergentagent.com/job_builder-hub-442/artifacts/1hq3991m_IMG-20260422-WA0008.jpg',
    createdAt: 'Featured Work',
    isCustom: false,
  },
  {
    id: 'default-3',
    title: 'Designer Wall Panel',
    category: 'Wall Panel',
    tagKey: 'g_tag_wall',
    url: 'https://customer-assets.emergentagent.com/job_builder-hub-442/artifacts/kdmiqu00_IMG-20260422-WA0009.jpg',
    createdAt: 'Featured Work',
    isCustom: false,
  },
  {
    id: 'default-4',
    title: 'Interior Woodwork',
    category: 'Interior Work',
    tagKey: 'g_tag_interior',
    url: 'https://customer-assets.emergentagent.com/job_builder-hub-442/artifacts/q4mhbhee_IMG-20260422-WA0006.jpg',
    createdAt: 'Featured Work',
    isCustom: false,
  },
  {
    id: 'default-5',
    title: 'Modular Kitchen',
    category: 'Modular Kitchen',
    tagKey: 'g_tag_kitchen',
    url: 'https://customer-assets.emergentagent.com/job_builder-hub-442/artifacts/cwcv9dz2_IMG-20260422-WA0001.jpg',
    createdAt: 'Featured Work',
    isCustom: false,
  },
];

let galleryItems = [...defaultGalleryItems];

function detectImageType(buffer) {
  if (!buffer || buffer.length < 12) return null;
  // JPEG: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return { ext: 'jpg', mime: 'image/jpeg' };
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47
  ) {
    return { ext: 'png', mime: 'image/png' };
  }
  // WEBP: RIFF....WEBP
  if (
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return { ext: 'webp', mime: 'image/webp' };
  }
  return null;
}

app.get('/api/gallery', (req, res) => {
  res.json({ items: galleryItems });
});

app.post('/api/gallery', requireAdminAuth, (req, res) => {
  try {
    const rawTitle = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
    const rawCategory = typeof req.body?.category === 'string' ? req.body.category.trim() : '';
    const imageDataUrl = typeof req.body?.imageDataUrl === 'string' ? req.body.imageDataUrl.trim() : '';

    const title = (rawTitle || 'Custom Woodwork Project').slice(0, 80);
    const category = (rawCategory || 'Project').slice(0, 40);

    const match = imageDataUrl.match(/^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=\s]+)$/);
    if (!match) {
      return res.status(400).json({ error: 'Please upload a valid JPG, PNG, or WebP image.' });
    }

    const base64Body = match[2].replace(/\s+/g, '');
    const buffer = Buffer.from(base64Body, 'base64');
    if (buffer.length === 0 || buffer.length > 8 * 1024 * 1024) {
      return res.status(400).json({ error: 'Image must be under 8 MB.' });
    }

    const detected = detectImageType(buffer);
    if (!detected) {
      return res.status(400).json({ error: 'Uploaded file is not a valid JPG, PNG, or WebP image.' });
    }

    const id = crypto.randomUUID();
    const filename = `${id}.${detected.ext}`;
    const targetPath = path.resolve(UPLOADS_DIR, filename);
    if (!targetPath.startsWith(UPLOADS_DIR + path.sep)) {
      return res.status(400).json({ error: 'Invalid upload path.' });
    }

    fs.writeFileSync(targetPath, buffer);

    const newItem = {
      id,
      title,
      category,
      tagKey: null,
      url: `/uploads/${filename}`,
      filename,
      createdAt: new Date().toLocaleString('en-IN'),
      isCustom: true,
    };

    galleryItems.unshift(newItem);
    return res.status(201).json({ item: newItem, items: galleryItems });
  } catch (err) {
    console.error('Gallery upload error:', err);
    return res.status(500).json({ error: 'Could not save the uploaded project image.' });
  }
});

app.delete('/api/gallery/:id', requireAdminAuth, (req, res) => {
  const id = String(req.params.id || '').trim();
  const idx = galleryItems.findIndex((item) => item.id === id);
  if (idx === -1) {
    return res.status(404).json({ error: 'Gallery item not found.' });
  }

  const [removed] = galleryItems.splice(idx, 1);
  if (removed.isCustom && removed.filename) {
    const filePath = path.resolve(UPLOADS_DIR, path.basename(removed.filename));
    if (filePath.startsWith(UPLOADS_DIR + path.sep) && fs.existsSync(filePath)) {
      try {
        fs.unlinkSync(filePath);
      } catch (unlinkErr) {
        console.warn('Could not delete uploaded image file:', unlinkErr.message);
      }
    }
  }

  res.json({ ok: true, items: galleryItems });
});

/* ===================== GOOGLE MAPS GROUNDING (GEMINI) ===================== */
function isSafeHttpUrl(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

app.post('/api/maps-grounding', async (req, res) => {
  try {
    const query = typeof req.body?.query === 'string' ? req.body.query.trim() : '';
    if (!query || query.length > 400) {
      return res.status(400).json({ error: 'Please enter a location question (up to 400 characters).' });
    }

    const ai = getGeminiClient();
    if (!ai) {
      return res.status(503).json({
        error: 'Gemini API key is not configured yet. Please check Settings > Secrets.',
      });
    }

    let latLng = undefined;
    const rawLat = req.body?.latLng?.latitude;
    const rawLng = req.body?.latLng?.longitude;
    if (
      typeof rawLat === 'number' &&
      typeof rawLng === 'number' &&
      Number.isFinite(rawLat) &&
      Number.isFinite(rawLng) &&
      rawLat >= -90 &&
      rawLat <= 90 &&
      rawLng >= -180 &&
      rawLng <= 180
    ) {
      latLng = { latitude: rawLat, longitude: rawLng };
    }

    const prompt =
      `Context: Sharma ji Carpentry Works is a local woodwork & furniture workshop at Shree Mishri Sharma Niwas, Tetahali, Barharia, Siwan, Bihar 841232, India. ` +
      `Answer the following location question accurately and concisely using Google Maps data:\n\n${query}`;

    const config = {
      tools: [{ googleMaps: {} }],
    };

    if (latLng) {
      config.toolConfig = {
        retrievalConfig: {
          latLng,
        },
      };
    }

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: prompt,
      config,
    });

    const text = response.text || '';
    const rawChunks = response.candidates?.[0]?.groundingMetadata?.groundingChunks || [];
    const seenUris = new Set();
    const sources = [];

    for (const chunk of rawChunks) {
      const mapsChunk = chunk?.maps;
      if (!mapsChunk) continue;

      if (mapsChunk.uri && isSafeHttpUrl(mapsChunk.uri) && !seenUris.has(mapsChunk.uri)) {
        seenUris.add(mapsChunk.uri);
        const snippets = [];
        const reviewSnippets = mapsChunk.placeAnswerSources?.reviewSnippets || [];
        for (const snippet of reviewSnippets) {
          if (snippet?.uri && isSafeHttpUrl(snippet.uri)) {
            snippets.push({
              title: snippet.title || 'Google Maps Review',
              uri: snippet.uri,
            });
          }
        }
        sources.push({
          title: mapsChunk.title || 'View on Google Maps',
          uri: mapsChunk.uri,
          reviewSnippets: snippets,
        });
      }
    }

    return res.json({
      text,
      sources,
    });
  } catch (err) {
    console.error('Maps grounding error:', err);
    const status = Number(err?.status) || 500;
    if (status === 429) {
      return res.status(429).json({
        error: 'Request limit reached. Please try again in a moment.',
      });
    }
    if (status === 403 || status === 400) {
      return res.status(status).json({
        error: 'Unable to query Google Maps data. Please check your API key in Settings > Secrets.',
      });
    }
    return res.status(500).json({
      error: 'Failed to retrieve Google Maps data. Please try again.',
    });
  }
});

/* ===================== STATIC FILES ===================== */
app.use('/uploads', express.static(UPLOADS_DIR));
app.use(express.static(__dirname));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, HOST, () => {
  console.log(`Server running at http://${HOST}:${PORT}`);
});
