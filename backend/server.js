const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { Readable } = require('stream');

const app = express();

// Hide harmless parser and internal errors from youtubei.js in the console.
import('youtubei.js')
    .then(({ Log }) => { if (Log && Log.setLevel) Log.setLevel(Log.Level.NONE); })
    .catch(() => {});

// Create uploads directories
const createUploadDirs = () => {
    const dirs = [
        path.join(__dirname, 'uploads', 'songs'),
        path.join(__dirname, 'uploads', 'covers')
    ];
    dirs.forEach(dir => {
        if (!fs.existsSync(dir)) {
            fs.mkdirSync(dir, { recursive: true });
            console.log(`✅ Created directory: ${dir}`);
        }
    });
};
createUploadDirs();

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
app.use('/uploads/songs', express.static(path.join(__dirname, 'uploads', 'songs')));
app.use('/uploads/covers', express.static(path.join(__dirname, 'uploads', 'covers')));
// Serve the app itself, so other devices can open http://<server-ip>:<PORT>/
app.use(express.static(path.join(__dirname, '..', 'frontend')));

// Load backend/.env when the app starts, so values in it work with npm start.
// Values that are already set in the shell are not changed.
try {
    const envPath = path.join(__dirname, '.env');
    if (fs.existsSync(envPath)) {
        for (const line of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
            const text = line.trim();
            if (!text || text.startsWith('#')) continue;
            const i = text.indexOf('=');
            if (i < 1) continue;
            const key = text.slice(0, i).trim();
            let val = text.slice(i + 1).trim();
            if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) val = val.slice(1, -1);
            if (process.env[key] === undefined) process.env[key] = val;
        }
    }
} catch (e) { /* .env is optional */ }

// Config
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/harmony';
const JWT_SECRET = process.env.JWT_SECRET || 'harmony_jwt_secret_key_2023';
const PORT = process.env.PORT || 5000;

// MongoDB Connection
mongoose.connect(MONGODB_URI)
    .then(() => console.log('✅ MongoDB connected successfully'))
    .catch(err => {
        console.error('❌ MongoDB connection error:', err);
        process.exit(1);
    });

// Schemas
const userSchema = new mongoose.Schema({
    name: { type: String, trim: true },
    email: {
        type: String,
        unique: true,
        required: true,
        lowercase: true,
        trim: true
    },
    password: { type: String, required: true },
    role: { type: String, enum: ['user', 'admin'], default: 'user' },
    likedSongs: [{ type: mongoose.Schema.Types.Mixed }],
    playlists: [{
        name: String,
        songs: [{ type: mongoose.Schema.Types.Mixed }],
        createdAt: { type: Date, default: Date.now }
    }],
    lastMood: {
        mood: String,
        query: String,
        at: Date
    },
    listeningHistory: [{
        songId: { type: mongoose.Schema.Types.ObjectId, ref: 'Song' },
        youtubeId: String,
        title: String,
        artist: String,
        genre: String,
        language: String,
        playedAt: { type: Date, default: Date.now }
    }]
}, { timestamps: true });

const songSchema = new mongoose.Schema({
    title: String,
    artist: String,
    album: String,
    duration: Number,
    cover: String,
    audioUrl: String,
    language: String,
    genre: String,
    youtubeId: { type: String, index: true },
    source: { type: String, default: 'local' },
    plays: { type: Number, default: 0 }
}, { timestamps: true });

const lyricSchema = new mongoose.Schema({
    songId: String,
    title: String,
    artist: String,
    lyrics: String,
    language: String,
    wordCount: Number,
    lines: [{ time: Number, text: String }],
    synced: { type: Boolean, default: false },
    source: { type: String, default: 'pending' }
}, { timestamps: true });

const metaSchema = new mongoose.Schema({
    key: { type: String, unique: true },
    value: mongoose.Schema.Types.Mixed
});

const User = mongoose.model('User', userSchema);
const Song = mongoose.model('Song', songSchema);
const Lyric = mongoose.model('Lyric', lyricSchema);
const Meta = mongoose.model('Meta', metaSchema);

// Auth Middleware
const auth = async (req, res, next) => {
    try {
        const token = req.header('Authorization')?.replace('Bearer ', '');
        if (!token) return res.status(401).json({ success: false, message: 'No token' });

        const decoded = jwt.verify(token, JWT_SECRET);
        const user = await User.findById(decoded.userId);
        if (!user) return res.status(401).json({ success: false, message: 'Invalid token' });

        req.user = user;
        next();
    } catch (error) {
        res.status(401).json({ success: false, message: 'Session expired. Please login again.' });
    }
};

const optionalAuth = async (req, res, next) => {
    try {
        const token = req.header('Authorization')?.replace('Bearer ', '');
        if (token) {
            const decoded = jwt.verify(token, JWT_SECRET);
            req.user = await User.findById(decoded.userId);
        }
    } catch (error) { /* ignore bad token */ }
    next();
};

const adminAuth = async (req, res, next) => {
    auth(req, res, () => {
        if (req.user.role !== 'admin') {
            return res.status(403).json({ success: false, message: 'Admin access only' });
        }
        next();
    });
};

// ====================== AUTH ROUTES ======================

const publicUser = (user) => ({
    id: user._id,
    name: user.name,
    email: user.email,
    role: user.role || 'user'
});

// Register
app.post('/api/auth/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ success: false, message: "Email and password are required" });
        }
        if (password.length < 6) {
            return res.status(400).json({ success: false, message: "Password must be at least 6 characters" });
        }

        const existingUser = await User.findOne({ email: email.toLowerCase() });
        if (existingUser) {
            return res.status(400).json({ success: false, message: "User already exists with this email" });
        }

        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);

        const user = new User({
            name: name ? name.trim() : email.split('@')[0],
            email: email.toLowerCase().trim(),
            password: hashedPassword,
            role: 'user'
        });

        await user.save();

        const token = jwt.sign({ userId: user._id }, JWT_SECRET, { expiresIn: '30d' });

        res.status(201).json({
            success: true,
            message: "Account created successfully!",
            data: {
                token,
                user: publicUser(user)
            }
        });
    } catch (error) {
        console.error(error);
        if (error.code === 11000) {
            return res.status(400).json({ success: false, message: "Email already registered" });
        }
        res.status(500).json({ success: false, message: "Server error" });
    }
});

// Login
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ success: false, message: "Email and password are required" });
        }

        const user = await User.findOne({ email: email.toLowerCase() });
        if (!user) {
            return res.status(400).json({ success: false, message: "No account found. Please sign up first." });
        }

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ success: false, message: "Invalid password" });
        }

        const token = jwt.sign({ userId: user._id }, JWT_SECRET, { expiresIn: '30d' });

        res.json({
            success: true,
            message: "Login successful!",
            data: {
                token,
                user: publicUser(user)
            }
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ success: false, message: "Server error" });
    }
});

// Get Current User
app.get('/api/auth/me', auth, async (req, res) => {
    res.json({
        success: true,
        data: { user: publicUser(req.user) }
    });
});

// ====================== SONGS & LYRICS DATA ======================

// Old local catalog. It is kept only to remember which titles an admin deleted.
// All songs now stream from YouTube Music, so the app works on any device.
const songCatalog = [
    { file: "apna_bana_le", title: "Apna Bana Le", artist: "Arijit Singh", album: "Bhediya", duration: 204, language: "hindi", genre: "romantic" },
    { file: "bailando", title: "Bailando", artist: "Enrique Iglesias", album: "Sex and Love", duration: 243, language: "spanish", genre: "pop" },
    { file: "blinding_lights", title: "Blinding Lights", artist: "The Weeknd", album: "After Hours", duration: 203, language: "english", genre: "pop" },
    { file: "butta_bomma", title: "Butta Bomma", artist: "Armaan Malik", album: "Ala Vaikunthapurramuloo", duration: 213, language: "telugu", genre: "romantic" },
    { file: "chaiyya_chaiyya", title: "Chaiyya Chaiyya", artist: "Sukhwinder Singh", album: "Dil Se", duration: 405, language: "hindi", genre: "folk" },
    { file: "dakiti", title: "Dakiti", artist: "Bad Bunny", album: "El Ultimo Tour Del Mundo", duration: 205, language: "spanish", genre: "pop" },
    { file: "dance_monkey", title: "Dance Monkey", artist: "Tones and I", album: "The Kids Are Coming", duration: 209, language: "english", genre: "pop" },
    { file: "despacito", title: "Despacito", artist: "Luis Fonsi", album: "Vida", duration: 229, language: "spanish", genre: "pop" },
    { file: "dynamite", title: "Dynamite", artist: "BTS", album: "Dynamite", duration: 199, language: "korean", genre: "k-pop" },
    { file: "kesariya", title: "Kesariya", artist: "Arijit Singh", album: "Brahmastra", duration: 280, language: "hindi", genre: "romantic" },
    { file: "kutty_story", title: "Kutty Story", artist: "Vijay", album: "Master", duration: 232, language: "tamil", genre: "pop" },
    { file: "la_bicicleta", title: "La Bicicleta", artist: "Shakira", album: "El Dorado", duration: 235, language: "spanish", genre: "pop" },
    { file: "lut_gaye", title: "Lut Gaye", artist: "Arijit Singh", album: "Ludo", duration: 252, language: "hindi", genre: "romantic" },
    { file: "maruvaarthai", title: "Maruvaarthai", artist: "Sid Sriram", album: "Enai Noki Paayum Thota", duration: 269, language: "tamil", genre: "romantic" },
    { file: "megham_karukatha", title: "Megham Karukatha", artist: "Sid Sriram", album: "Megham Karukatha", duration: 241, language: "tamil", genre: "romantic" },
    { file: "mi_gente", title: "Mi Gente", artist: "J Balvin", album: "Vibras", duration: 189, language: "spanish", genre: "pop" },
    { file: "naanga_vera_maari", title: "Naanga Vera Maari", artist: "Anirudh Ravichander", album: "Velaikkaran", duration: 227, language: "tamil", genre: "pop" },
    { file: "oo_antava", title: "Oo Antava", artist: "Indravathi Chauhan", album: "Pushpa", duration: 224, language: "telugu", genre: "romantic" },
    { file: "ramuloo_ramulaa", title: "Ramuloo Ramulaa", artist: "Anurag Kulkarni", album: "Ala Vaikunthapurramuloo", duration: 226, language: "telugu", genre: "folk" },
    { file: "saami_saami", title: "Saami Saami", artist: "Mounika Yadav", album: "Pushpa", duration: 228, language: "telugu", genre: "folk" },
    { file: "samajavaragamana", title: "Samajavaragamana", artist: "Sid Sriram", album: "Ala Vaikunthapurramuloo", duration: 237, language: "telugu", genre: "romantic" },
    { file: "senorita", title: "Senorita", artist: "Shawn Mendes", album: "Shawn Mendes", duration: 191, language: "spanish", genre: "pop" },
    { file: "shape_of_you", title: "Shape of You", artist: "Ed Sheeran", album: "÷", duration: 233, language: "english", genre: "pop" },
    { file: "srivali", title: "Srivali", artist: "Sid Sriram", album: "Pushpa", duration: 284, language: "telugu", genre: "romantic" },
    { file: "stay", title: "Stay", artist: "The Kid LAROI", album: "F*ck Love 3", duration: 155, language: "english", genre: "pop" },
    { file: "taki_taki", title: "Taki Taki", artist: "DJ Snake", album: "Carte Blanche", duration: 231, language: "spanish", genre: "pop" },
    { file: "tere_vaaste", title: "Tere Vaaste", artist: "Dhvani Bhanushali", album: "Tere Vaaste", duration: 208, language: "hindi", genre: "romantic" },
    { file: "tum_hi_ho", title: "Tum Hi Ho", artist: "Arijit Singh", album: "Aashiqui 2", duration: 234, language: "hindi", genre: "romantic" },
    { file: "vaathi_coming", title: "Vaathi Coming", artist: "Anirudh Ravichander", album: "Master", duration: 231, language: "tamil", genre: "folk" },
    { file: "why_this_kolaveri_di", title: "Why This Kolaveri Di", artist: "Dhanush", album: "3", duration: 250, language: "tamil", genre: "folk" }
];

// Keep only songs whose audio and cover files exist and are not empty.
function hasMedia(relativeUrl) {
    if (!relativeUrl || !relativeUrl.startsWith('/uploads/')) return false;
    const fullPath = path.join(__dirname, relativeUrl);
    try {
        const stat = fs.statSync(fullPath);
        return stat.isFile() && stat.size > 0;
    } catch {
        return false;
    }
}

async function getDeletedTitles() {
    const m = await Meta.findOne({ key: 'deletedSeedTitles' });
    return Array.isArray(m?.value) ? m.value : [];
}

async function addDeletedTitle(title) {
    await Meta.updateOne({ key: 'deletedSeedTitles' }, { $addToSet: { value: title } }, { upsert: true });
}

async function removeDeletedTitle(title) {
    await Meta.updateOne({ key: 'deletedSeedTitles' }, { $pull: { value: title } });
}

const YT_AUDIO_PATH_RE = /^\/api\/youtube\/audio\/[A-Za-z0-9_-]{11}$/;

async function seedSongs() {
    try {
        // Every song must stream from YouTube Music. Remove songs that used
        // audio files on this computer, because other devices do not have them.
        const existing = await Song.find();
        let removed = 0;
        let removedMixes = 0;
        for (const song of existing) {
            const audio = String(song.audioUrl || song.fileUrl || '');
            const isYt = !!song.youtubeId || YT_AUDIO_PATH_RE.test(audio);
            if (!isYt) {
                await Song.deleteOne({ _id: song._id });
                removed++;
            } else if (isLongYtMix(song)) {
                // Old syncs could save long mixes. Remove them from the library.
                await Song.deleteOne({ _id: song._id });
                removedMixes++;
            }
        }
        // Remove lyric rows that belong to the removed songs.
        const titles = (await Song.find({}, { title: 1 })).map(s => s.title).filter(Boolean);
        await Lyric.deleteMany({ title: { $nin: titles } });
        console.log(`✅ Song library ready: ${existing.length - removed - removedMixes} streaming songs` + (removed ? `, ${removed} device songs removed` : '') + (removedMixes ? `, ${removedMixes} long mixes removed` : ''));
    } catch (e) {
        console.error('Seed error:', e);
    }
}

// ====================== LIVE LYRICS (LRCLIB) ======================

function parseLrc(lrc) {
    const lines = [];
    for (const raw of String(lrc).split(/\r?\n/)) {
        const m = raw.match(/^\[(\d{1,3}):(\d{1,2}(?:\.\d+)?)\]\s*(.*)$/);
        if (m && m[3].trim()) {
            lines.push({ time: parseInt(m[1], 10) * 60 + parseFloat(m[2]), text: m[3].trim() });
        }
    }
    return lines.sort((a, b) => a.time - b.time);
}

async function lookupLrclib(title, artist, duration) {
    const q = new URLSearchParams({ track_name: title, artist_name: artist || '' });
    const r = await fetch(`https://lrclib.net/api/search?${q}`, {
        headers: { 'User-Agent': 'HarmonyMusicApp/1.0 (local demo)' },
        signal: AbortSignal.timeout(9000)
    });
    if (!r.ok) throw new Error('LRCLIB status ' + r.status);
    const list = await r.json();
    if (!Array.isArray(list) || !list.length) return null;

    const norm = s => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
    const t = norm(title);
    const a = norm(artist);
    const scored = list.map(x => {
        let score = 0;
        if (norm(x.trackName) === t) score += 5;
        if (a && norm(x.artistName).includes(a)) score += 3;
        else if (a && norm(x.artistName).includes(a.split(' ')[0])) score += 2;
        if (x.syncedLyrics) score += 4;
        else if (x.plainLyrics) score += 1;
        if (duration && x.duration && Math.abs(x.duration - duration) <= 8) score += 2;
        return { x, score };
    }).sort((p, q) => q.score - p.score);
    return scored[0].x;
}

async function enrichLyrics(force = false) {
    try {
        const pending = await Lyric.find(force ? {} : { source: { $nin: ['lrclib', 'missing'] } });
        if (!pending.length) return 0;
        let done = 0;
        const width = 4;
        for (let i = 0; i < pending.length; i += width) {
            const chunk = pending.slice(i, i + width);
            await Promise.all(chunk.map(async l => {
                try {
                    const song = await Song.findOne({ title: l.title });
                    const rec = await lookupLrclib(l.title, l.artist, song && song.duration);
                    if (!rec) {
                        await Lyric.updateOne({ _id: l._id }, { $set: { source: 'missing' } });
                        return;
                    }
                    const lines = rec.syncedLyrics ? parseLrc(rec.syncedLyrics) : [];
                    const plain = rec.plainLyrics || lines.map(x => x.text).join('\n') || '';
                    const text = lines.length ? lines.map(x => x.text).join('\n') : plain;
                    if (!text.trim()) {
                        await Lyric.updateOne({ _id: l._id }, { $set: { source: 'missing' } });
                        return;
                    }
                    await Lyric.updateOne({ _id: l._id }, {
                        $set: {
                            lyrics: text,
                            lines,
                            synced: lines.length > 0,
                            source: 'lrclib',
                            wordCount: text.split(/\s+/).filter(Boolean).length
                        }
                    });
                    done++;
                } catch (e) {
                    console.log(`Lyrics fetch failed for "${l.title}": ${e.message}`);
                }
            }));
        }
        console.log(`✅ Live lyrics: ${done}/${pending.length} songs loaded from LRCLIB`);
        return done;
    } catch (e) {
        console.error('enrichLyrics error:', e.message);
        return 0;
    }
}

// ====================== YOUTUBE SEARCH & STREAMING ======================

let ytClientPromise = null;
function getYtClient() {
    if (!ytClientPromise) {
        ytClientPromise = import('youtubei.js')
            .then(({ Innertube }) => Innertube.create({ retrieve_player: true, lang: 'en', location: 'US' }))
            .catch(err => { ytClientPromise = null; throw err; });
    }
    return ytClientPromise;
}

const ytAudioCache = new Map();
const YT_ID_RE = /^[A-Za-z0-9_-]{11}$/;

function parseDurationSeconds(d) {
    if (!d) return 0;
    if (typeof d === 'number') return d;
    if (typeof d.seconds === 'number') return d.seconds;
    const parts = String(d.text || d).split(':').map(n => parseInt(n, 10));
    if (parts.some(isNaN)) return 0;
    return parts.reduce((total, n) => total * 60 + n, 0);
}

// Long mixes and compilations are not songs. Skip them in every song list.
function isLongYtMix(r) {
    if (!r) return true;
    if (r.duration && r.duration > 15 * 60) return true;
    const title = String(r.title || '');
    if (/\b\d+\s*(?:hours?|hrs?)\b/i.test(title)) return true;
    if (/\b(?:full album|full movie|all songs|jukebox|non[\s-]?stop|mega ?mix|playlist|loop)\b/i.test(title)) return true;
    return false;
}

// Turn a YouTube Music song item into the shape the app uses.
function ytSongItemToResult(it) {
    if (!it) return null;
    const videoId = it.id || it.video_id;
    if (!videoId || !YT_ID_RE.test(String(videoId))) return null;
    const title = it.title && it.title.toString ? it.title.toString().trim() : '';
    if (!title) return null;
    const artist = (it.artists || []).map(a => a.name).filter(Boolean).join(', ')
        || (it.author && it.author.toString ? it.author.toString().trim() : '')
        || 'YouTube Music';
    const album = (it.album && it.album.name) || (typeof it.album === 'string' ? it.album : '');
    return {
        videoId: String(videoId),
        title,
        artist,
        album,
        cover: `https://i.ytimg.com/vi/${videoId}/mqdefault.jpg`,
        duration: parseDurationSeconds(it.duration)
    };
}

// Search the full YouTube Music song catalog.
async function searchYtMusicSongs(q, limit) {
    try {
        const yt = await getYtClient();
        const result = await yt.music.search(q, { type: 'song' });
        const items = (result && result.songs && result.songs.contents) || [];
        const out = [];
        for (const it of items) {
            const r = ytSongItemToResult(it);
            if (r && isLongYtMix(r)) continue;
            if (r && !out.some(x => x.videoId === r.videoId)) out.push(r);
            if (out.length >= limit) break;
        }
        return out;
    } catch (e) {
        console.warn('YouTube Music search failed:', e.message);
        return [];
    }
}

// Similar songs from YouTube Music radio, used for autoplay and taste sync.
const ytRelatedCache = new Map();
async function getYtRelatedSongs(videoId, limit = 10) {
    if (!YT_ID_RE.test(String(videoId))) return [];
    const cached = ytRelatedCache.get(videoId);
    if (cached && cached.expires > Date.now()) return cached.songs.slice(0, limit);
    const yt = await getYtClient();
    let panel;
    try {
        panel = await yt.music.getUpNext(videoId, true);
    } catch (e) {
        console.warn('YouTube related failed:', e.message);
        return [];
    }
    const list = (panel && panel.contents) || [];
    const songs = [];
    for (const raw of list) {
        const it = raw.type === 'PlaylistPanelVideo' ? raw
            : (raw.primary && raw.primary.type === 'PlaylistPanelVideo' ? raw.primary : null);
        if (!it) continue;
        const id = it.video_id || (it.endpoint && it.endpoint.payload && it.endpoint.payload.videoId);
        if (!id || !YT_ID_RE.test(String(id)) || id === videoId) continue;
        if (songs.some(s => s.videoId === id)) continue;
        const title = it.title && it.title.toString ? it.title.toString().trim() : '';
        if (!title) continue;
        const artist = (it.artists && it.artists.length ? it.artists.map(a => a.name).join(', ') : '')
            || (it.author && it.author.toString ? it.author.toString().trim() : '')
            || 'YouTube Music';
        const rel = {
            videoId: String(id),
            title,
            artist,
            album: (it.album && it.album.name) || '',
            cover: `https://i.ytimg.com/vi/${id}/mqdefault.jpg`,
            duration: parseDurationSeconds(it.duration)
        };
        if (isLongYtMix(rel)) continue;
        songs.push(rel);
    }
    ytRelatedCache.set(videoId, { songs, expires: Date.now() + 30 * 60 * 1000 });
    if (ytRelatedCache.size > 300) ytRelatedCache.delete(ytRelatedCache.keys().next().value);
    return songs.slice(0, limit);
}

// Save a YouTube Music song to the library (or update it).
async function upsertYoutubeSong(r, defaults = {}) {
    if (!r || !r.videoId || !YT_ID_RE.test(r.videoId)) return null;
    const set = {
        title: r.title || 'YouTube song',
        artist: r.artist || 'YouTube Music',
        album: r.album || '',
        duration: r.duration || 0,
        cover: r.cover || `https://i.ytimg.com/vi/${r.videoId}/mqdefault.jpg`,
        audioUrl: `/api/youtube/audio/${r.videoId}`,
        source: 'youtube'
    };
    if (defaults.language) set.language = defaults.language;
    if (defaults.genre) set.genre = defaults.genre;
    try {
        return await Song.findOneAndUpdate(
            { youtubeId: r.videoId },
            { $set: set, $setOnInsert: { plays: 0 } },
            { upsert: true, new: true }
        );
    } catch (e) {
        console.warn('YouTube song save error:', e.message);
        return null;
    }
}

// YouTube needs a PO token to allow reading more than the first 1 MB of audio.
let poMinterPromise = null;

async function createPoMinter() {
    const { BotGuardClient } = await import('bgutils-js/botguard');
    const { WebPoMinter } = await import('bgutils-js/webpo');
    const { buildURL, parseLooseJSON, getHeaders, USER_AGENT } = await import('bgutils-js/utils');
    const { JSDOM, VirtualConsole } = await import('jsdom');
    const { Platform } = await import('youtubei.js');

    Platform.shim.eval = async (data) => new Function(data.output)();
    // A silent virtual console hides "Not implemented: getContext" notes from jsdom.
    const silentConsole = new VirtualConsole();
    const dom = new JSDOM('<!DOCTYPE html><html lang="en"><head><title></title></head><body></body></html>', {
        url: 'https://www.youtube.com', referrer: 'https://www.youtube.com/', userAgent: USER_AGENT,
        virtualConsole: silentConsole
    });
    const pageHtml = await (await fetch('https://www.youtube.com', {
        headers: { accept: '*/*', 'accept-language': 'en-US,en;q=0.7', 'user-agent': USER_AGENT },
        signal: AbortSignal.timeout(15000)
    })).text();
    const ytcfg = pageHtml.match(/ytcfg\.set\(({.+?})\);/s);
    if (!ytcfg) throw new Error('Could not read the YouTube page');
    dom.window.yt = { config_: JSON.parse(ytcfg[1]) };
    Object.assign(globalThis, {
        yt: dom.window.yt,
        window: dom.window,
        document: dom.window.document,
        location: dom.window.location,
        origin: dom.window.origin
    });
    if (!('navigator' in globalThis)) {
        Object.defineProperty(globalThis, 'navigator', { value: dom.window.navigator, configurable: true });
    }

    const attest = pageHtml.match(/window\.ytAtN\(\s*({[\s\S]*?})\s*\)/);
    if (!attest) throw new Error('Could not read the YouTube challenge');
    const challenge = parseLooseJSON(attest[1]).R;
    const interpreterUrl = challenge.bgChallenge.interpreterUrl.privateDoNotAccessOrElseTrustedResourceUrlWrappedValue;
    new Function(await (await fetch(`https:${interpreterUrl}`, { signal: AbortSignal.timeout(15000) })).text())();

    const botGuardClient = await BotGuardClient.create({
        program: challenge.bgChallenge.program,
        globalName: challenge.bgChallenge.globalName,
        globalObject: globalThis
    });
    const webPoSignalOutput = [];
    const botguardResponse = await botGuardClient.snapshot({ webPoSignalOutput });
    const itRes = await fetch(buildURL('GenerateIT', true), {
        method: 'POST',
        headers: getHeaders(),
        body: JSON.stringify(['O43z0dpjhgX20SCx4KAo', botguardResponse]),
        signal: AbortSignal.timeout(15000)
    });
    const [integrityToken, estimatedTtlSecs, mintRefreshThreshold, websafeFallbackToken] = await itRes.json();
    const minter = await WebPoMinter.create(
        { integrityToken, estimatedTtlSecs, mintRefreshThreshold, websafeFallbackToken },
        webPoSignalOutput
    );
    return {
        minter,
        expires: Date.now() + Math.max(300, (estimatedTtlSecs || 3600) - 300) * 1000
    };
}

async function getPoToken(videoId) {
    if (!poMinterPromise) {
        poMinterPromise = createPoMinter().catch(err => { poMinterPromise = null; throw err; });
    }
    let state = await poMinterPromise;
    if (Date.now() > state.expires) {
        poMinterPromise = createPoMinter().catch(err => { poMinterPromise = null; throw err; });
        state = await poMinterPromise;
    }
    return state.minter.mintAsWebsafeString(videoId);
}

// A good link can serve a real range beyond the first 1 MB. Some links
// answer a single-byte request at 1 MB but stop after that.
async function probeYtLink(url) {
    const start = 1024 * 1024;
    try {
        const probe = await fetch(url, {
            headers: { Range: `bytes=${start}-${start + 65535}` },
            signal: AbortSignal.timeout(12000)
        });
        // 416 means the whole file is smaller than 1 MB, so it plays fully.
        const ok = probe.status === 200 || probe.status === 206 || probe.status === 416;
        if (!ok) {
            let body = '';
            try { body = (await probe.text()).slice(0, 300); } catch (e) { /* ignore */ }
            console.warn('YouTube audio probe status:', probe.status, body.replace(/\s+/g, ' '));
        } else if (probe.body) { try { await probe.body.cancel(); } catch (e) { /* ignore */ } }
        return ok;
    } catch (e) {
        console.warn('YouTube audio probe error:', e.message);
        return false;
    }
}

async function resolveYtAudio(videoId, attempt = 1) {
    const cached = ytAudioCache.get(videoId);
    if (cached && cached.expires > Date.now() + 60000) return cached;

    let pot = null;
    try {
        pot = await getPoToken(videoId);
    } catch (e) {
        console.warn('YouTube token error:', e.message);
    }
    // Use a fresh client for audio links. A long-lived client can return
    // links that YouTube rejects after it has been used for many searches.
    const { Innertube } = await import('youtubei.js');
    const yt = await Innertube.create({ retrieve_player: true, lang: 'en', location: 'US' });

    // Collect links from more than one client and test each one at 1 MB.
    const candidates = [];
    const seen = new Set();
    const diag = [];
    for (const client of ['VISIONOS', 'IOS', 'ANDROID_VR', 'TV', 'WEB_EMBEDDED', 'ANDROID', 'MWEB', 'WEB']) {
        let info;
        try {
            info = await yt.getInfo(videoId, pot ? { client, po_token: pot } : { client });
        } catch (e) {
            diag.push(`${client}: ERR ${String((e && e.message) || e).slice(0, 140)}`);
            continue;
        }
        const st = info.playability_status || {};
        const formats = (info.streaming_data && info.streaming_data.adaptive_formats) || [];
        const audio = formats.filter(f => String(f.mime_type || '').startsWith('audio') && f.url);
        diag.push(`${client}: ${st.status || '?'}${st.reason ? ' ' + st.reason : ''} audio=${audio.length}`);
        const best = (type) => audio
            .filter(f => String(f.mime_type || '').includes(type))
            .sort((a, b) => (b.bitrate || 0) - (a.bitrate || 0))[0];
        // Prefer MP4/M4A audio (works in all browsers), then WebM/Opus
        for (const pick of [best('mp4'), best('webm')].filter(Boolean)) {
            if (!pick.url || seen.has(pick.url)) continue;
            seen.add(pick.url);
            candidates.push({
                url: pick.url,
                mime: String(pick.mime_type || 'audio/mp4').split(';')[0],
                expires: Date.now() + 2 * 60 * 60 * 1000
            });
        }
    }
    if (!candidates.length) {
        console.warn('YouTube audio clients:', diag.join(' | '));
        const err = new Error('No audio stream found for this video');
        err.details = diag.join(' | ');
        throw err;
    }

    // Pick the first link that can serve data beyond the first 1 MB.
    let chosen = null;
    for (const c of candidates) {
        if (await probeYtLink(c.url)) { chosen = c; break; }
    }
    if (!chosen) {
        if (attempt < 3) {
            // The token was not accepted. Make a new token and try again.
            poMinterPromise = null;
            await new Promise(r => setTimeout(r, 500 * attempt));
            return resolveYtAudio(videoId, attempt + 1);
        }
        console.warn('YouTube audio: no link passed the probe, using the first link');
        chosen = candidates[0];
    }

    ytAudioCache.set(videoId, chosen);
    if (ytAudioCache.size > 200) ytAudioCache.delete(ytAudioCache.keys().next().value);
    return chosen;
}

// ====================== YOUTUBE LIBRARY CATALOG ======================
// Fills the library with many more songs from YouTube Music (all stream
// through /api/youtube/audio/:videoId), so the app is not limited to the
// small local catalog.
const YT_CATALOG_TTL = 12 * 60 * 60 * 1000;
let ytSyncPromise = null;
const YT_CATEGORIES = [
    { language: 'hindi', genre: 'bollywood', queries: ['hindi top songs', 'bollywood hits'] },
    { language: 'english', genre: 'pop', queries: ['english top songs', 'english pop hits'] },
    { language: 'telugu', genre: 'tollywood', queries: ['telugu top songs', 'telugu hits'] },
    { language: 'tamil', genre: 'kollywood', queries: ['tamil top songs', 'tamil hits'] },
    { language: 'spanish', genre: 'latin', queries: ['spanish top songs', 'latin hits'] },
    { language: 'punjabi', genre: 'punjabi', queries: ['punjabi top songs', 'punjabi hits'] },
    { language: 'korean', genre: 'k-pop', queries: ['korean top songs', 'kpop hits'] }
];

async function getDeletedYoutubeIds() {
    const m = await Meta.findOne({ key: 'deletedYoutubeIds' });
    return Array.isArray(m?.value) ? m.value : [];
}

async function doSyncYoutubeCatalog(force) {
    const meta = await Meta.findOne({ key: 'ytCatalogSync' });
    const last = meta && meta.value ? new Date(meta.value).getTime() : 0;
    if (!force && last && Date.now() - last < YT_CATALOG_TTL) return { added: 0, updated: 0, skipped: true };

    const yt = await getYtClient();
    const deletedIds = new Set(await getDeletedYoutubeIds());
    let added = 0, updated = 0;

    for (const cat of YT_CATEGORIES) {
        for (const q of cat.queries) {
            let result;
            try {
                result = await yt.music.search(q, { type: 'song' });
            } catch (e) {
                console.warn(`YouTube catalog search failed (${q}):`, e.message);
                continue;
            }
            const items = (result && result.songs && result.songs.contents) || [];
            for (const it of items) {
                const videoId = it.id;
                if (!videoId || !YT_ID_RE.test(videoId) || deletedIds.has(videoId)) continue;
                const title = it.title && it.title.toString ? it.title.toString().trim() : '';
                if (!title) continue;
                const artist = (it.artists || []).map(a => a.name).filter(Boolean).join(', ') || 'YouTube';
                const duration = parseDurationSeconds(it.duration);
                if (isLongYtMix({ title, duration })) continue;
                const doc = {
                    title,
                    artist,
                    album: (it.album && it.album.name) || '',
                    duration,
                    cover: `https://i.ytimg.com/vi/${videoId}/mqdefault.jpg`,
                    audioUrl: `/api/youtube/audio/${videoId}`,
                    language: cat.language,
                    genre: cat.genre,
                    youtubeId: videoId,
                    source: 'youtube'
                };
                const r = await Song.updateOne(
                    { youtubeId: videoId },
                    { $set: doc, $setOnInsert: { plays: 0 } },
                    { upsert: true }
                );
                if (r.upsertedCount) added++;
                else if (r.modifiedCount) updated++;
            }
        }
    }

    await Meta.updateOne({ key: 'ytCatalogSync' }, { $set: { value: new Date().toISOString() } }, { upsert: true });
    console.log(`✅ YouTube catalog: ${added} songs added, ${updated} updated`);
    return { added, updated };
}

function syncYoutubeCatalog(force = false) {
    if (ytSyncPromise) return ytSyncPromise;
    ytSyncPromise = doSyncYoutubeCatalog(force)
        .catch(e => { console.error('YouTube catalog sync error:', e.message); return { added: 0, updated: 0 }; })
        .finally(() => { ytSyncPromise = null; });
    return ytSyncPromise;
}

// ====================== SONGS FOR EACH USER ======================
// After a user plays a song, the app adds more songs to the library: radio
// songs like the last song, plus songs from the artists and language the
// user listens to most. This makes the app work like a full music app.
const interestSyncLast = new Map();
const INTEREST_SYNC_TTL = 15 * 60 * 1000;
let interestSyncCount = 0;

async function doInterestSync(userId, seed = {}) {
    const user = await User.findById(userId);
    if (!user) return { added: 0, updated: 0 };
    const history = Array.isArray(user.listeningHistory) ? user.listeningHistory : [];
    const recent = history.slice(-30).reverse();

    const artistW = {}, genreW = {}, langW = {};
    for (const h of recent) {
        for (const name of String(h.artist || '').split(',').map(x => x.trim()).filter(Boolean)) {
            artistW[name] = (artistW[name] || 0) + 1;
        }
        if (h.genre) genreW[h.genre] = (genreW[h.genre] || 0) + 1;
        if (h.language) langW[h.language] = (langW[h.language] || 0) + 1;
    }
    const topKey = (obj) => Object.entries(obj).sort((a, b) => b[1] - a[1])[0]?.[0] || '';
    const topArtist = topKey(artistW);
    const topGenre = seed.genre || topKey(genreW);
    const topLang = seed.language || topKey(langW);
    const defaults = { language: topLang, genre: topGenre };

    // Find the last played song that has a YouTube video, to start the radio.
    let seedVideoId = seed.youtubeId || '';
    if (!seedVideoId) {
        const lastWithId = recent.find(h => h.youtubeId);
        if (lastWithId) seedVideoId = lastWithId.youtubeId;
    }
    if (!seedVideoId && seed.songId) {
        const s = await Song.findById(seed.songId).catch(() => null);
        if (s && s.youtubeId) seedVideoId = s.youtubeId;
    }
    if (!seedVideoId && recent[0] && recent[0].songId) {
        const s = await Song.findById(recent[0].songId).catch(() => null);
        if (s && s.youtubeId) seedVideoId = s.youtubeId;
    }

    const yt = await getYtClient();
    const found = [];
    const seen = new Set();
    const add = (list) => {
        for (const r of list || []) {
            if (!r || !r.videoId || seen.has(r.videoId) || isLongYtMix(r)) continue;
            seen.add(r.videoId);
            found.push(r);
        }
    };

    if (seedVideoId && YT_ID_RE.test(seedVideoId)) {
        add(await getYtRelatedSongs(seedVideoId, 20));
    }
    if (found.length < 15 && topArtist && topArtist !== 'YouTube Music') {
        try {
            const res = await yt.music.search(`${topArtist} top songs`, { type: 'song' });
            add(((res && res.songs && res.songs.contents) || []).map(ytSongItemToResult).filter(Boolean));
        } catch (e) { console.warn('Interest search failed:', e.message); }
    }
    const moodQuery = `${topLang} ${topGenre} songs`.trim();
    if (found.length < 10 && (topLang || topGenre)) {
        try {
            const res = await yt.music.search(moodQuery, { type: 'song' });
            add(((res && res.songs && res.songs.contents) || []).map(ytSongItemToResult).filter(Boolean));
        } catch (e) { console.warn('Interest search failed:', e.message); }
    }

    const deletedIds = new Set(await getDeletedYoutubeIds());
    let added = 0, updated = 0;
    for (const r of found) {
        if (deletedIds.has(r.videoId)) continue;
        const existed = await Song.findOne({ youtubeId: r.videoId }, { _id: 1 }).lean();
        const saved = await upsertYoutubeSong(r, defaults);
        if (!saved) continue;
        if (existed) updated++; else added++;
    }
    return { added, updated };
}

function syncFromInterest(userId, seed = {}) {
    if (!userId) return;
    const key = String(userId);
    const last = interestSyncLast.get(key) || 0;
    if (Date.now() - last < INTEREST_SYNC_TTL) return;
    interestSyncLast.set(key, Date.now());
    interestSyncCount++;
    doInterestSync(key, seed)
        .then(r => { if (r && (r.added || r.updated)) console.log(`✅ Songs for you: ${r.added} added, ${r.updated} updated`); })
        .catch(e => console.warn('Interest sync error:', e.message))
        .finally(() => { interestSyncCount--; });
}

// ====================== USER TASTE, MOOD AND SAVED LIBRARY ======================

function userTaste(user) {
    const artistW = {}, langW = {}, favArtists = new Set();
    const history = user && Array.isArray(user.listeningHistory) ? user.listeningHistory : [];
    for (const h of history) {
        for (const name of String(h.artist || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean)) {
            artistW[name] = (artistW[name] || 0) + 1;
        }
        if (h.language) langW[h.language] = (langW[h.language] || 0) + 1;
    }
    const liked = user && Array.isArray(user.likedSongs) ? user.likedSongs : [];
    for (const s of liked) {
        if (!s || typeof s !== 'object') continue;
        for (const name of String(s.artist || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean)) {
            favArtists.add(name);
        }
    }
    return { artistW, langW, favArtists };
}

const moodCache = new Map();
const MOOD_CACHE_TTL = 10 * 60 * 1000;

// Find songs for a mood and move the user's favorite artists up.
async function getMoodResults(user, query, limit = 10, mood = '') {
    const q = String(query || '').trim();
    if (!q) return [];
    const key = `${user ? user._id : 'guest'}|${q.toLowerCase()}|${limit}`;
    const hit = moodCache.get(key);
    if (hit && hit.expires > Date.now()) return hit.songs;
    let found = [];
    try {
        found = await searchYtMusicSongs(q, Math.min(25, Math.max(limit + 5, 15)));
    } catch (e) {
        found = [];
    }
    if (!found.length) return [];
    const taste = userTaste(user);
    const topLang = Object.entries(taste.langW).sort((a, b) => b[1] - a[1])[0]?.[0] || '';
    const scored = found.map((r, i) => {
        let score = found.length - i;
        for (const name of String(r.artist || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean)) {
            if (taste.favArtists.has(name)) score += 12;
            if (taste.artistW[name]) score += Math.min(taste.artistW[name], 6) * 1.5;
        }
        if (topLang && String(r.title || '').toLowerCase().includes(topLang)) score += 2;
        return { r, score };
    }).sort((a, b) => b.score - a.score);
    const songs = scored.map(x => x.r).slice(0, limit);
    moodCache.set(key, { songs, expires: Date.now() + MOOD_CACHE_TTL });
    if (moodCache.size > 200) moodCache.delete(moodCache.keys().next().value);
    return songs;
}

// Keep only the song fields we need when saving favorites and playlists.
function cleanSongSnapshot(song) {
    if (!song || typeof song !== 'object') return null;
    const str = v => (typeof v === 'string' ? v.slice(0, 500) : '');
    const id = str(song._id) || str(song.id);
    if (!id) return null;
    return {
        _id: id,
        youtubeId: str(song.youtubeId),
        title: str(song.title).slice(0, 200),
        artist: str(song.artist).slice(0, 200),
        album: str(song.album),
        cover: str(song.cover),
        audioUrl: str(song.audioUrl),
        duration: Number(song.duration) || 0,
        language: str(song.language),
        genre: str(song.genre),
        source: str(song.source) || 'local'
    };
}

// ====================== ADMIN SEED ======================

async function seedAdmin() {
    try {
        const email = (process.env.ADMIN_EMAIL || 'admin@harmony.com').trim();
        const adminPassword = process.env.ADMIN_PASSWORD || 'Admin@123';
        let user = await User.findOne({ email });
        if (!user) {
            const salt = await bcrypt.genSalt(10);
            const hashedPassword = await bcrypt.hash(adminPassword, salt);
            user = new User({ name: 'Admin', email, password: hashedPassword, role: 'admin' });
            await user.save();
            console.log(`✅ Admin account created: ${email}`);
        } else if (user.role !== 'admin') {
            user.role = 'admin';
            await user.save();
        }
    } catch (e) {
        console.error('seedAdmin error:', e.message);
    }
}

// Health Check
app.get('/api/health', (req, res) => res.json({ message: 'Harmony Server is running ✅' }));

// Get All Songs
app.get('/api/songs', async (req, res) => {
    const songs = await Song.find().sort({ createdAt: -1 });
    res.json({ success: true, data: { songs, syncing: !!ytSyncPromise || interestSyncCount > 0 } });
});

// Add or update YouTube songs in the library (admin only)
app.post('/api/youtube/sync', adminAuth, async (req, res) => {
    try {
        const result = await syncYoutubeCatalog(true);
        res.json({ success: true, data: result });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Could not update the YouTube catalog' });
    }
});

// Download a song file
app.get('/api/songs/:id/download', async (req, res) => {
    try {
        const song = await Song.findById(req.params.id);
        if (!song) return res.status(404).json({ success: false, message: 'Song not found' });
        const rel = song.audioUrl || song.fileUrl;
        if (!hasMedia(rel)) return res.status(404).json({ success: false, message: 'Audio file not available' });
        const ext = path.extname(rel) || '.mp3';
        const safe = String(song.title || 'song').replace(/[^\w\s-]/g, '').trim().replace(/\s+/g, '_') || 'song';
        res.download(path.join(__dirname, rel), `${safe}${ext}`);
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// Record a play (updates play count and user listening history)
app.post('/api/songs/:id/play', optionalAuth, async (req, res) => {
    try {
        const song = await Song.findByIdAndUpdate(req.params.id, { $inc: { plays: 1 } }, { new: true });
        if (!song) return res.status(404).json({ success: false, message: 'Song not found' });
        if (req.user) {
            await User.updateOne({ _id: req.user._id }, {
                $push: {
                    listeningHistory: {
                        $each: [{
                            songId: song._id,
                            youtubeId: song.youtubeId || '',
                            title: song.title,
                            artist: song.artist,
                            genre: song.genre,
                            language: song.language,
                            playedAt: new Date()
                        }],
                        $slice: -200
                    }
                }
            });
            syncFromInterest(req.user._id, {
                songId: song._id,
                youtubeId: song.youtubeId || '',
                genre: song.genre,
                language: song.language
            });
        }
        res.json({ success: true, data: { plays: song.plays } });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// Recommendations based on listening habits
app.get('/api/recommendations', optionalAuth, async (req, res) => {
    try {
        const songs = await Song.find();
        if (!songs.length) return res.json({ success: true, data: { recommendations: [], personalized: false } });

        const history = req.user && Array.isArray(req.user.listeningHistory) ? req.user.listeningHistory : [];
        if (!history.length) {
            const top = [...songs]
                .sort((a, b) => (b.plays || 0) - (a.plays || 0))
                .slice(0, 8)
                .map(song => ({ song, reason: 'Popular on Harmony' }));
            return res.json({ success: true, data: { recommendations: top, personalized: false } });
        }

        const genreW = {}, langW = {}, artistW = {};
        const playedIds = new Set();
        for (const h of history) {
            if (h.genre) genreW[h.genre] = (genreW[h.genre] || 0) + 1;
            if (h.language) langW[h.language] = (langW[h.language] || 0) + 1;
            for (const name of String(h.artist || '').split(',').map(x => x.trim()).filter(Boolean)) {
                artistW[name] = (artistW[name] || 0) + 1;
            }
            if (h.songId) playedIds.add(String(h.songId));
        }

        const scored = songs.map(song => {
            let score = (genreW[song.genre] || 0) * 3
                + (langW[song.language] || 0) * 2
                + Math.min((song.plays || 0) / 100, 1);
            let matchedArtist = '';
            for (const name of String(song.artist || '').split(',').map(x => x.trim()).filter(Boolean)) {
                if (artistW[name]) {
                    score += artistW[name] * 4;
                    if (!matchedArtist) matchedArtist = name;
                }
            }
            const wasPlayed = playedIds.has(String(song._id));
            if (wasPlayed) score *= 0.35; // prefer songs the user has not played yet

            let reason = 'Popular on Harmony';
            if (matchedArtist) reason = `Because you listen to ${matchedArtist}`;
            else if (genreW[song.genre]) reason = `More ${song.genre} songs like your recent plays`;
            else if (langW[song.language]) reason = `${song.language.charAt(0).toUpperCase()}${song.language.slice(1)} songs you may like`;
            return { song, score, reason };
        }).sort((a, b) => b.score - a.score).slice(0, 8);

        res.json({
            success: true,
            data: {
                recommendations: scored.map(s => ({ song: s.song, reason: s.reason })),
                personalized: true
            }
        });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// YouTube search: find any song from all of YouTube Music, then YouTube videos
app.get('/api/youtube/search', async (req, res) => {
    try {
        const q = String(req.query.q || '').trim();
        if (!q) return res.status(400).json({ success: false, message: 'Type something to search' });
        const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 15, 1), 25);

        // First: songs from YouTube Music (the full music catalog).
        const results = await searchYtMusicSongs(q, limit);

        // Then: fill the rest with YouTube video results if needed.
        if (results.length < limit) {
            try {
                const yt = await getYtClient();
                const result = await yt.search(q, { type: 'video' });
                const videos = (result.results || []).filter(v => v.type === 'Video' && v.video_id);
                for (const v of videos) {
                    if (results.length >= limit) break;
                    if (results.some(r => r.videoId === v.video_id)) continue;
                    const item = {
                        videoId: v.video_id,
                        title: v.title && v.title.toString ? v.title.toString() : String(v.title || ''),
                        artist: (v.author && v.author.name) || 'YouTube',
                        album: '',
                        cover: `https://i.ytimg.com/vi/${v.video_id}/mqdefault.jpg`,
                        duration: parseDurationSeconds(v.duration)
                    };
                    if (isLongYtMix(item)) continue;
                    results.push(item);
                }
            } catch (e) {
                if (!results.length) throw e;
                console.warn('YouTube video search failed:', e.message);
            }
        }
        res.json({ success: true, data: { query: q, results } });
    } catch (error) {
        console.error('YouTube search error:', error.message);
        res.status(502).json({ success: false, message: 'YouTube search is not available right now' });
    }
});

// Similar songs from YouTube Music (used for autoplay when the queue ends)
app.get('/api/youtube/related/:videoId', async (req, res) => {
    try {
        const videoId = req.params.videoId;
        if (!YT_ID_RE.test(videoId)) {
            return res.status(400).json({ success: false, message: 'Invalid video id' });
        }
        const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 10, 1), 25);
        const results = await getYtRelatedSongs(videoId, limit);
        res.json({ success: true, data: { results } });
    } catch (error) {
        console.error('YouTube related error:', error.message);
        res.status(502).json({ success: false, message: 'Similar songs are not available right now' });
    }
});

// Save a played YouTube song to the library and record the play
app.post('/api/youtube/plays', optionalAuth, async (req, res) => {
    try {
        const body = req.body || {};
        const videoId = String(body.videoId || '').trim();
        if (!YT_ID_RE.test(videoId)) return res.status(400).json({ success: false, message: 'Invalid video id' });

        // Use the language and genre the user listens to most.
        let language = '', genre = '';
        if (req.user && Array.isArray(req.user.listeningHistory)) {
            const langW = {}, genreW = {};
            for (const h of req.user.listeningHistory) {
                if (h.language) langW[h.language] = (langW[h.language] || 0) + 1;
                if (h.genre) genreW[h.genre] = (genreW[h.genre] || 0) + 1;
            }
            const topKey = (obj) => Object.entries(obj).sort((a, b) => b[1] - a[1])[0]?.[0] || '';
            language = topKey(langW);
            genre = topKey(genreW);
        }
        const cover = String(body.cover || '');
        const song = await upsertYoutubeSong({
            videoId,
            title: String(body.title || '').trim() || 'YouTube song',
            artist: String(body.artist || '').trim() || 'YouTube Music',
            album: String(body.album || '').trim(),
            duration: Number(body.duration) || 0,
            cover: /^https?:\/\//.test(cover) ? cover : `https://i.ytimg.com/vi/${videoId}/mqdefault.jpg`
        }, { language, genre });
        if (!song) return res.status(500).json({ success: false, message: 'Could not save this song' });

        const updated = await Song.findByIdAndUpdate(song._id, { $inc: { plays: 1 } }, { new: true });
        if (req.user) {
            await User.updateOne({ _id: req.user._id }, {
                $push: {
                    listeningHistory: {
                        $each: [{
                            songId: song._id,
                            youtubeId: videoId,
                            title: song.title,
                            artist: song.artist,
                            genre: song.genre,
                            language: song.language,
                            playedAt: new Date()
                        }],
                        $slice: -200
                    }
                }
            });
            syncFromInterest(req.user._id, { youtubeId: videoId, language: song.language, genre: song.genre });
        }
        res.json({ success: true, data: { songId: song._id, plays: updated ? updated.plays : 1 } });
    } catch (error) {
        console.error('YouTube play record error:', error.message);
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// Play a YouTube result through the backend
app.get('/api/youtube/audio/:videoId', async (req, res) => {
    const videoId = req.params.videoId;
    if (!YT_ID_RE.test(videoId)) {
        return res.status(400).json({ success: false, message: 'Invalid video id' });
    }

    // YouTube audio links accept only a bounded Range (about 1 MB or less).
    const YT_CHUNK = 1024 * 1024;
    const rangeMatch = /^bytes=(\d+)-(\d*)$/.exec(String(req.headers.range || '').trim());
    const clientRange = !!rangeMatch;
    const start = rangeMatch ? parseInt(rangeMatch[1], 10) : 0;
    const askedEnd = rangeMatch && rangeMatch[2] ? parseInt(rangeMatch[2], 10) : null;

    const ac = new AbortController();
    res.on('close', () => { if (!res.writableEnded) ac.abort(); });

    const fetchRange = async (entry, from, to) => {
        const r = await fetch(entry.url, { headers: { Range: `bytes=${from}-${to}` }, signal: ac.signal });
        if (r.status !== 206) {
            if (r.body) { try { await r.body.cancel(); } catch (e) { /* ignore */ } }
            throw new Error('YouTube audio link failed with status ' + r.status);
        }
        const cr = r.headers.get('content-range') || '';
        const crStart = parseInt(cr.replace(/^bytes\s+/, '').split('-')[0], 10);
        if (!isNaN(crStart) && crStart !== from) {
            if (r.body) { try { await r.body.cancel(); } catch (e) { /* ignore */ } }
            throw new Error('YouTube audio link gave a wrong range');
        }
        return r;
    };
    const readTotal = async (entry) => {
        const r = await fetch(entry.url, { headers: { Range: `bytes=${start}-${start}` }, signal: ac.signal });
        const cr = r.headers.get('content-range') || '';
        if (r.body) { try { await r.body.cancel(); } catch (e) { /* ignore */ } }
        const total = parseInt(cr.split('/')[1], 10);
        if (!total || isNaN(total)) throw new Error('Could not read the audio size');
        return total;
    };

    try {
        let entry = await resolveYtAudio(videoId);
        let total;
        try {
            total = await readTotal(entry);
        } catch (e) {
            if (e.name === 'AbortError') return;
            // The link may have expired. Get a new link and try once more.
            ytAudioCache.delete(videoId);
            entry = await resolveYtAudio(videoId);
            total = await readTotal(entry);
        }
        if (start >= total) {
            res.setHeader('Content-Range', `bytes */${total}`);
            return res.status(416).json({ success: false, message: 'Range not valid' });
        }
        const end = askedEnd === null ? total - 1 : Math.min(askedEnd, total - 1);
        if (end < start) return res.status(416).json({ success: false, message: 'Range not valid' });

        res.status(clientRange ? 206 : 200);
        res.setHeader('Content-Type', entry.mime);
        res.setHeader('Content-Length', String(end - start + 1));
        if (clientRange) res.setHeader('Content-Range', `bytes ${start}-${end}/${total}`);
        res.setHeader('Accept-Ranges', 'bytes');
        res.setHeader('Cache-Control', 'no-store');
        if (req.query.download) {
            const ext = entry.mime.includes('mp4') ? '.m4a' : '.webm';
            const name = String(req.query.name || 'song').replace(/[^\w\s-]/g, '').trim().replace(/\s+/g, '_').slice(0, 60) || 'song';
            res.setHeader('Content-Disposition', `attachment; filename="${name}${ext}"`);
        }

        // Send the file in 1 MB pieces, one after another.
        let pos = start;
        let failures = 0;
        while (pos <= end && !res.destroyed) {
            const chunkEnd = Math.min(pos + YT_CHUNK - 1, end);
            let upstream = null;
            try {
                upstream = await fetchRange(entry, pos, chunkEnd);
            } catch (e) {
                if (e.name === 'AbortError') return;
                failures++;
                if (failures >= 4) throw e;
                // The link can stop working in the middle of a song.
                // Get a new link and continue from the same byte.
                ytAudioCache.delete(videoId);
                entry = await resolveYtAudio(videoId);
                continue;
            }
            if (!upstream || !upstream.body) throw new Error('YouTube audio link gave no data');
            let got = 0;
            await new Promise((resolve) => {
                const stream = Readable.fromWeb(upstream.body);
                let done = false;
                const finish = () => {
                    if (done) return;
                    done = true;
                    res.off('close', finish);
                    resolve();
                };
                stream.on('data', (buf) => { got += buf.length; });
                stream.on('error', finish);
                stream.on('end', finish);
                res.on('close', finish);
                stream.pipe(res, { end: false });
            });
            pos += got;
            if (got > 0) {
                failures = 0;
            } else {
                failures++;
                if (failures >= 4) throw new Error('YouTube audio stopped in the middle');
                ytAudioCache.delete(videoId);
                entry = await resolveYtAudio(videoId);
            }
        }
        if (!res.destroyed) res.end();
    } catch (error) {
        if (error.name === 'AbortError') return;
        console.error('YouTube audio error:', error.message, error.details ? '[' + error.details + ']' : '');
        if (!res.headersSent) {
            const body = { success: false, message: 'Could not load this audio' };
            if (req.query.debug) body.details = error.details || error.message;
            res.status(502).json(body);
        } else res.destroy();
    }
});

// Voice for short app messages (login welcome). Returns MP3 audio.
const ttsCache = new Map();
app.get('/api/tts', async (req, res) => {
    try {
        const lang = /^[a-z]{2}(-[A-Za-z]{2})?$/.test(String(req.query.lang || 'en')) ? String(req.query.lang || 'en') : 'en';
        const text = String(req.query.text || '').replace(/\s+/g, ' ').trim().slice(0, 200);
        if (!text) return res.status(400).json({ success: false, message: 'Text is required' });
        const key = `${lang}|${text}`;
        if (ttsCache.has(key)) {
            res.setHeader('Content-Type', 'audio/mpeg');
            res.setHeader('Cache-Control', 'public, max-age=86400');
            return res.end(ttsCache.get(key));
        }
        const url = 'https://translate.google.com/translate_tts?ie=UTF-8&client=tw-ob&tl=' + encodeURIComponent(lang.split('-')[0]) + '&q=' + encodeURIComponent(text);
        const r = await fetch(url, {
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                'Referer': 'https://translate.google.com/'
            },
            signal: AbortSignal.timeout(10000)
        });
        if (!r.ok) throw new Error('Voice service status ' + r.status);
        const buf = Buffer.from(await r.arrayBuffer());
        if (!buf.length) throw new Error('Voice service gave no audio');
        if (ttsCache.size > 100) ttsCache.delete(ttsCache.keys().next().value);
        ttsCache.set(key, buf);
        res.setHeader('Content-Type', 'audio/mpeg');
        res.setHeader('Cache-Control', 'public, max-age=86400');
        res.end(buf);
    } catch (error) {
        console.error('Voice error:', error.message);
        res.status(502).json({ success: false, message: 'Could not make the voice' });
    }
});

// Lyrics lookup for songs that are not in the local library
app.get('/api/lyrics/lookup', async (req, res) => {
    try {
        const title = String(req.query.title || '').split('|')[0].replace(/\(.*?\)|\[.*?\]/g, '').trim();
        const artist = String(req.query.artist || '').trim();
        const duration = parseInt(req.query.duration, 10) || 0;
        if (!title) return res.json({ success: true, data: { lyric: null } });
        const rec = await lookupLrclib(title, artist, duration);
        if (!rec) return res.json({ success: true, data: { lyric: null } });
        const lines = rec.syncedLyrics ? parseLrc(rec.syncedLyrics) : [];
        const plain = rec.plainLyrics || lines.map(x => x.text).join('\n') || '';
        const text = lines.length ? lines.map(x => x.text).join('\n') : plain;
        if (!text.trim()) return res.json({ success: true, data: { lyric: null } });
        res.json({
            success: true,
            data: { lyric: { title, lines, synced: lines.length > 0, lyrics: text, source: 'lrclib' } }
        });
    } catch (error) {
        res.json({ success: true, data: { lyric: null } });
    }
});

// Home dashboard: trending, recently played, new releases, albums, artists
app.get('/api/home', optionalAuth, async (req, res) => {
    try {
        const songs = await Song.find().sort({ createdAt: -1 });
        const byId = new Map(songs.map(s => [String(s._id), s]));
        const plays = s => s.plays || 0;
        const time = s => new Date(s.createdAt || 0).getTime();

        // Trending songs: most played first, then newest
        const trending = [...songs]
            .sort((a, b) => plays(b) - plays(a) || time(b) - time(a))
            .slice(0, 10);

        // New releases: newest songs in the library
        const newReleases = songs.slice(0, 10);

        // User listening habits
        const history = req.user && Array.isArray(req.user.listeningHistory)
            ? req.user.listeningHistory.slice().reverse()
            : [];
        const genreW = {}, artistW = {};
        for (const h of history) {
            if (h.genre) genreW[h.genre] = (genreW[h.genre] || 0) + 1;
            if (h.artist) artistW[h.artist] = (artistW[h.artist] || 0) + 1;
        }

        // Recently played: newest first, no duplicates, only songs still in library
        const recent = [];
        const seen = new Set();
        for (const h of history) {
            const id = String(h.songId || '');
            if (!id || seen.has(id)) continue;
            const song = byId.get(id);
            if (!song) continue;
            seen.add(id);
            recent.push(song);
            if (recent.length >= 10) break;
        }

        // Albums grouped by album name
        const albumMap = new Map();
        for (const s of songs) {
            const name = (s.album || '').trim() || 'Single';
            const key = name.toLowerCase();
            if (!albumMap.has(key)) albumMap.set(key, { name, artist: s.artist, cover: s.cover, genre: s.genre, songs: [] });
            albumMap.get(key).songs.push(s);
        }
        const albums = [...albumMap.values()].map(a => {
            const p = a.songs.reduce((n, s) => n + plays(s), 0);
            const score = (artistW[a.artist] || 0) * 4 + (genreW[a.genre] || 0) * 3
                + Math.min(p / 50, 3) + Math.min(a.songs.length, 3) * 0.2;
            let reason = 'Popular on Harmony';
            if (artistW[a.artist]) reason = `Because you listen to ${a.artist}`;
            else if (genreW[a.genre]) reason = `More ${a.genre} music for you`;
            return {
                name: a.name,
                artist: a.artist,
                cover: a.cover,
                genre: a.genre,
                reason,
                songCount: a.songs.length,
                songs: a.songs,
                score
            };
        }).sort((a, b) => b.score - a.score).slice(0, 6).map(({ score, ...a }) => a);

        // Featured artists grouped by artist name
        const artistMap = new Map();
        for (const s of songs) {
            const name = (s.artist || 'Unknown artist').trim();
            const key = name.toLowerCase();
            if (!artistMap.has(key)) artistMap.set(key, { name, cover: s.cover, songs: [], totalPlays: 0 });
            const a = artistMap.get(key);
            a.songs.push(s);
            a.totalPlays += plays(s);
        }
        const artists = [...artistMap.values()].map(a => ({
            name: a.name,
            cover: a.cover,
            songCount: a.songs.length,
            totalPlays: a.totalPlays,
            songs: a.songs,
            reason: artistW[a.name] ? 'You listen to this artist' : 'Featured artist',
            score: (artistW[a.name] || 0) * 5 + Math.min(a.totalPlays, 100) / 10 + a.songs.length * 0.5
        })).sort((a, b) => b.score - a.score).slice(0, 8).map(({ score, ...a }) => a);

        // Songs for the last mood check (personalized with the user's taste).
        let mood = null;
        const savedMood = req.user && req.user.lastMood;
        if (savedMood && savedMood.query) {
            const moodSongs = await getMoodResults(req.user, savedMood.query, 10, savedMood.mood || 'your mood');
            if (moodSongs.length) mood = { mood: savedMood.mood || 'your mood', songs: moodSongs };
        }

        res.json({
            success: true,
            data: {
                trending,
                recentlyPlayed: recent,
                newReleases,
                albums,
                artists,
                mood,
                personalized: history.length > 0
            }
        });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// Get Song by ID
app.get('/api/songs/:id', async (req, res) => {
    try {
        const song = await Song.findById(req.params.id);
        if (!song) return res.status(404).json({ success: false, message: "Song not found" });
        res.json({ success: true, data: { song } });
    } catch (error) {
        res.status(404).json({ success: false, message: "Song not found" });
    }
});

// Lyrics Routes
app.get('/api/lyrics', async (req, res) => {
    const lyrics = await Lyric.find();
    res.json({ success: true, data: { lyrics } });
});

app.get('/api/lyrics/song/:songId', async (req, res) => {
    const lyric = await Lyric.findOne({ songId: req.params.songId });
    if (!lyric) return res.status(404).json({ success: false, message: "Lyrics not found" });
    res.json({ success: true, data: { lyric } });
});

// Seed Endpoint
app.get('/api/seed-songs', async (req, res) => {
    await seedSongs();
    res.json({ success: true, message: "Database seeded successfully" });
});

// ====================== ADMIN ROUTES ======================

app.get('/api/admin/stats', adminAuth, async (req, res) => {
    try {
        const [users, songs, genres, playAgg] = await Promise.all([
            User.countDocuments(),
            Song.countDocuments(),
            Song.distinct('genre'),
            Song.aggregate([{ $group: { _id: null, total: { $sum: '$plays' } } }])
        ]);
        res.json({
            success: true,
            data: {
                users,
                songs,
                genres: genres.filter(Boolean).length,
                totalPlays: playAgg[0]?.total || 0
            }
        });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

app.get('/api/admin/users', adminAuth, async (req, res) => {
    try {
        const users = await User.find().sort({ createdAt: -1 });
        res.json({
            success: true,
            data: {
                users: users.map(u => ({
                    id: u._id,
                    name: u.name,
                    email: u.email,
                    role: u.role || 'user',
                    createdAt: u.createdAt,
                    plays: (u.listeningHistory || []).length
                }))
            }
        });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

app.patch('/api/admin/users/:id', adminAuth, async (req, res) => {
    try {
        const { role } = req.body;
        if (!['user', 'admin'].includes(role)) {
            return res.status(400).json({ success: false, message: 'Role must be user or admin' });
        }
        if (String(req.user._id) === req.params.id && role !== 'admin') {
            return res.status(400).json({ success: false, message: 'You cannot remove your own admin role' });
        }
        const user = await User.findByIdAndUpdate(req.params.id, { $set: { role } }, { new: true });
        if (!user) return res.status(404).json({ success: false, message: 'User not found' });
        res.json({ success: true, data: { user: publicUser(user) } });
    } catch (error) {
        res.status(404).json({ success: false, message: 'User not found' });
    }
});

app.delete('/api/admin/users/:id', adminAuth, async (req, res) => {
    try {
        if (String(req.user._id) === req.params.id) {
            return res.status(400).json({ success: false, message: 'You cannot delete your own account' });
        }
        const user = await User.findByIdAndDelete(req.params.id);
        if (!user) return res.status(404).json({ success: false, message: 'User not found' });
        res.json({ success: true, message: 'User deleted' });
    } catch (error) {
        res.status(404).json({ success: false, message: 'User not found' });
    }
});

function cleanSongInput(body, isNew) {
    const out = {};
    const str = v => typeof v === 'string' ? v.trim() : '';
    if (isNew || body.title !== undefined) out.title = str(body.title);
    if (isNew || body.artist !== undefined) out.artist = str(body.artist);
    if (body.album !== undefined) out.album = str(body.album);
    if (body.genre !== undefined) out.genre = str(body.genre).toLowerCase() || 'other';
    if (body.language !== undefined) out.language = str(body.language).toLowerCase() || 'english';
    if (body.duration !== undefined) out.duration = Math.max(0, parseInt(body.duration, 10) || 0);
    if (isNew || body.audioUrl !== undefined) {
        const a = str(body.audioUrl);
        out.audioUrl = a.startsWith('/') ? a : '/' + a;
    }
    if (isNew || body.cover !== undefined) {
        const c = str(body.cover);
        out.cover = /^https?:\/\//i.test(c) ? c : (c ? (c.startsWith('/') ? c : '/' + c) : '/uploads/covers/default.jpg');
    }
    return out;
}

app.post('/api/admin/songs', adminAuth, async (req, res) => {
    try {
        const data = cleanSongInput(req.body, true);
        if (!data.title || !data.artist) {
            return res.status(400).json({ success: false, message: 'Title and artist are required' });
        }
        const isYtAudio = /^\/api\/youtube\/audio\/[A-Za-z0-9_-]{11}$/.test(data.audioUrl || '');
        if (!isYtAudio && !hasMedia(data.audioUrl)) {
            return res.status(400).json({ success: false, message: 'Audio file not found at that audio URL' });
        }
        if (!/^https?:\/\//i.test(data.cover || '') && !hasMedia(data.cover)) {
            return res.status(400).json({ success: false, message: 'Cover file not found at that cover URL' });
        }
        const exists = await Song.findOne({ title: data.title });
        if (exists) return res.status(400).json({ success: false, message: 'A song with this title already exists' });

        const song = await Song.create(data);
        await removeDeletedTitle(song.title);

        const stem = (song.audioUrl || '').split('/').pop().replace(/\.[^.]+$/, '');
        await Lyric.create({
            songId: `${stem}_${String(Date.now()).slice(-6)}`,
            title: song.title,
            artist: song.artist,
            language: song.language,
            lyrics: 'Lyrics are loading...',
            lines: [],
            synced: false,
            source: 'pending',
            wordCount: 0
        });
        enrichLyrics().catch(() => {});
        res.status(201).json({ success: true, data: { song } });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

app.patch('/api/admin/songs/:id', adminAuth, async (req, res) => {
    try {
        const song = await Song.findById(req.params.id);
        if (!song) return res.status(404).json({ success: false, message: 'Song not found' });

        const data = cleanSongInput(req.body, false);
        if (data.title === '' || data.artist === '') {
            return res.status(400).json({ success: false, message: 'Title and artist cannot be empty' });
        }
        const ytAudioRe = /^\/api\/youtube\/audio\/[A-Za-z0-9_-]{11}$/;
        if (data.audioUrl !== undefined && !ytAudioRe.test(data.audioUrl) && !hasMedia(data.audioUrl)) {
            return res.status(400).json({ success: false, message: 'Audio file not found at that audio URL' });
        }
        if (data.cover !== undefined && !/^https?:\/\//i.test(data.cover) && !hasMedia(data.cover)) {
            return res.status(400).json({ success: false, message: 'Cover file not found at that cover URL' });
        }

        const oldTitle = song.title;
        Object.assign(song, data);
        await song.save();

        // Keeping the old lyric row in sync with title/artist changes
        await Lyric.updateMany({ title: oldTitle }, { $set: { title: song.title, artist: song.artist } });

        res.json({ success: true, data: { song } });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

app.delete('/api/admin/songs/:id', adminAuth, async (req, res) => {
    try {
        const song = await Song.findByIdAndDelete(req.params.id);
        if (!song) return res.status(404).json({ success: false, message: 'Song not found' });
        await Lyric.deleteMany({ title: song.title });
        await User.updateMany({}, { $pull: { listeningHistory: { songId: song._id } } });
        if (songCatalog.some(c => c.title === song.title)) {
            await addDeletedTitle(song.title);
        }
        if (song.youtubeId) {
            await Meta.updateOne({ key: 'deletedYoutubeIds' }, { $addToSet: { value: song.youtubeId } }, { upsert: true });
        }
        res.json({ success: true, message: 'Song deleted' });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

app.post('/api/admin/genres/rename', adminAuth, async (req, res) => {
    try {
        const from = String(req.body.from || '').trim().toLowerCase();
        const to = String(req.body.to || '').trim().toLowerCase();
        if (!from || !to) return res.status(400).json({ success: false, message: 'Both genre names are required' });
        const result = await Song.updateMany({ genre: from }, { $set: { genre: to } });
        await User.updateMany(
            { 'listeningHistory.genre': from },
            { $set: { 'listeningHistory.$[e].genre': to } },
            { arrayFilters: [{ 'e.genre': from }] }
        );
        res.json({ success: true, message: `Renamed "${from}" to "${to}" (${result.modifiedCount} songs)` });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

app.delete('/api/admin/genres/:name', adminAuth, async (req, res) => {
    try {
        const name = String(req.params.name || '').trim().toLowerCase();
        const songs = await Song.find({ genre: name });
        if (!songs.length) return res.status(404).json({ success: false, message: 'Genre not found' });
        const titles = songs.map(s => s.title);
        const ids = songs.map(s => s._id);
        await Song.deleteMany({ genre: name });
        await Lyric.deleteMany({ title: { $in: titles } });
        await User.updateMany({}, { $pull: { listeningHistory: { songId: { $in: ids } } } });
        for (const t of titles) {
            if (songCatalog.some(c => c.title === t)) await addDeletedTitle(t);
        }
        res.json({ success: true, message: `Deleted genre "${name}" (${titles.length} songs)` });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// ====================== USER LIBRARY (FAVORITES & PLAYLISTS) ======================

app.get('/api/user/library', auth, async (req, res) => {
    try {
        const favorites = (req.user.likedSongs || []).filter(Boolean);
        const playlists = (req.user.playlists || []).map(p => ({
            name: p.name || 'Playlist',
            songs: (p.songs || []).filter(Boolean)
        }));
        res.json({ success: true, data: { favorites, playlists } });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

app.put('/api/user/library', auth, async (req, res) => {
    try {
        const body = req.body || {};
        const favoriteList = Array.isArray(body.favorites) ? body.favorites.slice(0, 500) : [];
        const playlistsIn = Array.isArray(body.playlists) ? body.playlists.slice(0, 100) : [];
        const favorites = favoriteList.map(cleanSongSnapshot).filter(Boolean);
        const playlists = playlistsIn.map(p => ({
            name: String((p && p.name) || 'Playlist').slice(0, 80),
            songs: (Array.isArray(p && p.songs) ? p.songs.slice(0, 500) : []).map(cleanSongSnapshot).filter(Boolean),
            createdAt: new Date()
        }));
        await User.updateOne({ _id: req.user._id }, { $set: { likedSongs: favorites, playlists } });
        res.json({ success: true, data: { favorites: favorites.length, playlists: playlists.length } });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// ====================== MOOD CHECK ======================

app.post('/api/mood', auth, async (req, res) => {
    try {
        const mood = String((req.body && req.body.mood) || 'your mood').slice(0, 60);
        const query = String((req.body && req.body.query) || '').trim().slice(0, 120);
        if (!query) return res.status(400).json({ success: false, message: 'Mood query is required' });
        await User.updateOne({ _id: req.user._id }, { $set: { lastMood: { mood, query, at: new Date() } } });
        res.json({ success: true, data: { mood, query } });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

app.get('/api/mood/songs', optionalAuth, async (req, res) => {
    try {
        const q = String(req.query.q || '').trim();
        const mood = String(req.query.mood || 'your mood').trim().slice(0, 60);
        if (!q) return res.status(400).json({ success: false, message: 'Type how you feel' });
        const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 10, 1), 25);
        const results = await getMoodResults(req.user, q, limit, mood);
        if (req.user) {
            await User.updateOne({ _id: req.user._id }, { $set: { lastMood: { mood, query: q, at: new Date() } } });
        }
        res.json({ success: true, data: { mood, query: q, results } });
    } catch (error) {
        console.error('Mood songs error:', error.message);
        res.status(502).json({ success: false, message: 'Could not load songs for your mood right now' });
    }
});

// ====================== AI MUSIC CHATBOT ======================
// Uses any OpenAI-compatible chat API. The default is Groq (free tier).
// Set AI_API_KEY in backend/.env to turn on AI replies. Without a key, it
// still searches YouTube Music and returns playable song cards.
const AI_API_KEY = String(process.env.AI_API_KEY || '').trim();
const AI_MODEL = String(process.env.AI_MODEL || 'openai/gpt-oss-20b').trim();
const AI_BASE_URL = String(process.env.AI_BASE_URL || 'https://api.groq.com/openai/v1').replace(/\/+$/, '');
const CHATBOT_SYSTEM_PROMPT = [
    'You are Harmony AI, a friendly music helper inside the Harmony music app.',
    'Help with songs, artists, moods, playlists and simple music facts.',
    'Use short sentences and simple English. Keep the reply under 80 words.',
    'You can suggest songs to play. Return only a JSON object with this shape:',
    '{"reply":"text for the user","queries":["short song search","another search"]}',
    'Add 1 to 3 short search queries when the user wants songs to listen to.',
    'Each query must be a song name, an artist name, or a mood with "songs".',
    'If the user asks a general music question, keep queries empty.',
    'Never use markdown, lists, or code blocks in reply.'
].join(' ');

function cleanChatHistory(history) {
    if (!Array.isArray(history)) return [];
    return history.slice(-8).map(m => ({
        role: m && m.role === 'assistant' ? 'assistant' : 'user',
        content: String((m && m.content) || '').trim().slice(0, 800)
    })).filter(m => m.content);
}

function parseChatbotJson(text) {
    const raw = String(text || '').trim().replace(/^```(?:json)?/i, '').replace(/```$/, '').trim();
    try { return JSON.parse(raw); } catch (e) { /* try the JSON inside the text */ }
    const start = raw.indexOf('{');
    const end = raw.lastIndexOf('}');
    if (start >= 0 && end > start) {
        try { return JSON.parse(raw.slice(start, end + 1)); } catch (e) { /* ignore */ }
    }
    return null;
}

function cleanChatQuery(message) {
    let q = String(message || '').toLowerCase().trim();
    q = q.replace(/[?.!,]+$/g, '').replace(/^(hey|hi|hello|ok|okay)\s+/i, '');
    q = q.replace(/^(please\s+)?(can you\s+|could you\s+|pls\s+)?/i, '');
    q = q.replace(/^(play|put on|find|search|suggest|recommend|give|show|list)\s+(me\s+)?(some\s+|a\s+|an\s+|the\s+)?/i, '');
    q = q.replace(/\b(songs?|music|tracks?)\s+(for|to listen to|that)\b/gi, '$1 ');
    return q.replace(/\s+/g, ' ').trim().slice(0, 120);
}

async function askAiChatbot(message, history) {
    if (!AI_API_KEY) return null;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 20000);
    try {
        const res = await fetch(`${AI_BASE_URL}/chat/completions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${AI_API_KEY}` },
            body: JSON.stringify({
                model: AI_MODEL,
                temperature: 0.6,
                messages: [
                    { role: 'system', content: CHATBOT_SYSTEM_PROMPT },
                    ...cleanChatHistory(history),
                    { role: 'user', content: message }
                ]
            }),
            signal: controller.signal
        });
        if (!res.ok) {
            console.warn('AI chatbot error:', res.status);
            return null;
        }
        const data = await res.json();
        const content = data && data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content;
        if (!content) return null;
        const parsed = parseChatbotJson(content);
        if (parsed && typeof parsed.reply === 'string' && parsed.reply.trim()) {
            return {
                reply: parsed.reply.trim().slice(0, 1200),
                queries: Array.isArray(parsed.queries)
                    ? parsed.queries.map(q => String(q || '').trim().slice(0, 120)).filter(Boolean).slice(0, 3)
                    : []
            };
        }
        const wantsSongs = /\b(play|song|songs|music|track|recommend|suggest|listen|playlist|mood|party|chill|romantic|sad|happy|workout|study|lofi)\b/i.test(message);
        const guessed = cleanChatQuery(message);
        return { reply: String(content).trim().slice(0, 1200), queries: wantsSongs && guessed ? [guessed] : [] };
    } catch (e) {
        console.warn('AI chatbot request failed:', e.message);
        return null;
    } finally {
        clearTimeout(timer);
    }
}

async function findChatbotSongs(queries, limit = 8) {
    const seen = new Set();
    const out = [];
    for (const query of queries) {
        if (!query || out.length >= limit) continue;
        const found = await searchYtMusicSongs(query, 6);
        for (const s of found) {
            if (isLongYtMix(s)) continue;
            const key = s.videoId || s.title;
            if (!key || seen.has(key)) continue;
            seen.add(key);
            out.push(s);
            if (out.length >= limit) break;
        }
    }
    return out;
}

function localChatbotReply(message) {
    const text = String(message || '').trim();
    const low = text.toLowerCase();
    if (/^(hi|hello|hey|yo|hii+|namaste|good (morning|evening|afternoon))\b/.test(low) && text.length < 40) {
        return { reply: 'Hi! I am Harmony AI. Tell me a mood, an artist, or a song name. I will find songs for you.', queries: [] };
    }
    if (/^(thanks|thank you|thx|ok|okay|cool|nice)\b/.test(low) && text.length < 40) {
        return { reply: 'You are welcome. Ask me for another song anytime.', queries: [] };
    }
    const q = cleanChatQuery(text) || text;
    return { reply: `Here are songs for "${q}". Tap Play to listen.`, queries: [q] };
}

app.post('/api/chatbot', auth, async (req, res) => {
    try {
        const message = String((req.body && req.body.message) || '').trim().slice(0, 1000);
        if (!message) return res.status(400).json({ success: false, message: 'Type a message first.' });
        let ai = await askAiChatbot(message, req.body && req.body.history);
        let source = 'ai';
        if (!ai) {
            ai = localChatbotReply(message);
            source = 'local';
        }
        const songs = await findChatbotSongs(ai.queries.slice(0, 3), 8);
        let reply = ai.reply;
        if (source === 'local' && ai.queries.length && !songs.length) {
            reply = `I could not find songs for "${ai.queries[0]}". Try a song name, an artist, or a mood.`;
        }
        res.json({ success: true, data: { reply, songs, source, aiEnabled: !!AI_API_KEY } });
    } catch (error) {
        console.error('Chatbot error:', error.message);
        res.status(500).json({ success: false, message: 'The music helper is not available right now.' });
    }
});

// ====================== LISTEN TOGETHER (ROOMS) ======================
// Friends join one room, listen to the same song together and chat.
// Rooms live in memory. Live updates go to every member with Server-Sent Events (SSE).
const rooms = new Map();
const ROOM_CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function userName(user) {
    return (user && (user.name || String(user.email || '').split('@')[0])) || 'Friend';
}

function roomCode(code) {
    return String(code || '').trim().toUpperCase();
}

function makeRoomCode() {
    for (let tries = 0; tries < 100; tries++) {
        let code = '';
        for (let i = 0; i < 6; i++) code += ROOM_CODE_CHARS[Math.floor(Math.random() * ROOM_CODE_CHARS.length)];
        if (!rooms.has(code)) return code;
    }
    return null;
}

function cleanRoomSong(song) {
    if (!song || typeof song !== 'object') return null;
    const str = (v, max) => String(v == null ? '' : v).trim().slice(0, max);
    const id = str(song.youtubeId || (String(song._id || '').startsWith('yt_') ? String(song._id).slice(3) : ''), 32);
    let audioUrl = str(song.audioUrl, 300);
    if (id && !audioUrl) audioUrl = `/api/youtube/audio/${id}`;
    if (!audioUrl && !id) return null;
    return {
        _id: str(song._id, 80) || 'yt_' + id,
        youtubeId: id,
        title: str(song.title, 200) || 'Song',
        artist: str(song.artist, 120) || 'Artist',
        album: str(song.album, 120),
        cover: str(song.cover, 300),
        audioUrl: audioUrl || `/api/youtube/audio/${id}`,
        duration: Math.max(0, Number(song.duration) || 0),
        source: id ? 'youtube' : 'local'
    };
}

function roomMembers(room) {
    const seen = new Map();
    for (const c of room.clients) {
        if (!seen.has(c.userId)) seen.set(c.userId, { id: c.userId, name: c.name });
    }
    // Keep the host in the list while the page reloads.
    if (!seen.has(room.hostId)) seen.set(room.hostId, { id: room.hostId, name: room.hostName });
    return [...seen.values()].map(m => ({ ...m, isHost: m.id === room.hostId }));
}

function roomPresence(room) {
    return { members: roomMembers(room), hostId: room.hostId, hostName: room.hostName, serverNow: Date.now() };
}

function roomGamePublic(room) {
    const g = room.game;
    const revealed = g.status === 'reveal';
    const answers = {};
    const choices = {};
    for (const [uid, a] of Object.entries(g.answers || {})) {
        answers[uid] = true;
        if (revealed) choices[uid] = a.index;
    }
    const scores = Object.entries(g.scores || {})
        .map(([id, s]) => ({ id, name: s.name, points: s.points }))
        .sort((a, b) => b.points - a.points || String(a.name).localeCompare(String(b.name)));
    return {
        round: g.round,
        status: g.status,
        prompt: g.prompt,
        options: g.options.slice(),
        correctIndex: revealed ? g.correctIndex : undefined,
        answers,
        choices: revealed ? choices : {},
        scores,
        songTitle: g.songTitle,
        serverNow: Date.now()
    };
}

function roomPublicState(room) {
    return {
        code: room.code,
        hostId: room.hostId,
        hostName: room.hostName,
        members: roomMembers(room),
        state: room.state,
        messages: room.messages,
        game: roomGamePublic(room),
        serverNow: Date.now()
    };
}

function shuffleList(list) {
    const a = list.slice();
    for (let i = a.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
}

// Build a guess-the-song question about the song that is playing now.
async function buildRoomGameQuestion(room) {
    const song = room.state && room.state.song;
    if (!song) return { error: 'Play a song first, then start the game.' };
    const title = String(song.title || '').trim();
    const artist = String(song.artist || '').trim();
    const types = [];
    if (title) types.push('title');
    if (artist) types.push('artist');
    if (!types.length) return { error: 'This song has no title or artist to guess.' };
    const kind = types[Math.floor(Math.random() * types.length)];
    const correct = kind === 'title' ? title : artist;
    const norm = (v) => String(v || '').trim().toLowerCase();
    const wrong = [];
    const addWrong = (v) => {
        const val = String(v || '').trim();
        if (!val || norm(val) === norm(correct)) return;
        if (wrong.some(w => norm(w) === norm(val))) return;
        wrong.push(val);
    };
    for (const s of (room.state.queue || [])) {
        if (!s) continue;
        addWrong(kind === 'title' ? s.title : s.artist);
    }
    if (wrong.length < 3) {
        try {
            const pool = await Song.find({}, { title: 1, artist: 1 }).sort({ plays: -1 }).limit(120).lean();
            for (const s of shuffleList(pool)) {
                addWrong(kind === 'title' ? s.title : s.artist);
                if (wrong.length >= 3) break;
            }
        } catch (e) { /* the catalog is optional for the game */ }
    }
    if (wrong.length < 3) return { error: 'Need more songs in the library to make answer choices.' };
    const options = shuffleList([correct, ...wrong.slice(0, 3)]);
    return {
        question: {
            prompt: kind === 'title' ? 'Which song is playing right now?' : 'Who sings this song?',
            options,
            correctIndex: options.indexOf(correct),
            songTitle: title || artist || 'Song'
        }
    };
}

function revealRoomGame(room) {
    const g = room.game;
    if (g.status !== 'question') return false;
    for (const [uid, a] of Object.entries(g.answers || {})) {
        if (a.index === g.correctIndex) {
            const prev = g.scores[uid] || { name: a.name, points: 0 };
            prev.name = a.name || prev.name;
            prev.points += 10;
            g.scores[uid] = prev;
        } else if (!g.scores[uid]) {
            g.scores[uid] = { name: a.name, points: 0 };
        }
    }
    g.status = 'reveal';
    roomSend(room, 'game', { game: roomGamePublic(room), serverNow: Date.now() });
    return true;
}

function roomSend(room, event, data) {
    const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const c of room.clients) {
        try { c.res.write(payload); } catch (e) { /* client closed */ }
    }
}

function promoteRoomHost(room, oldHostId) {
    room.hostGraceTimer = null;
    if (rooms.get(room.code) !== room) return;
    if (room.hostId !== oldHostId) return;
    if ([...room.clients].some(c => c.userId === oldHostId)) return;
    const next = room.clients.values().next().value;
    if (!next) return;
    room.hostId = next.userId;
    room.hostName = next.name;
    roomSend(room, 'presence', roomPresence(room));
    roomSend(room, 'notice', { text: `${next.name} is now the host`, serverNow: Date.now() });
}

function dropRoomClient(room, client) {
    if (!room.clients.delete(client)) return;
    const userStillHere = [...room.clients].some(c => c.userId === client.userId);
    if (!userStillHere && room.hostId === client.userId) {
        // Give the host a moment to come back (for example after a page refresh).
        clearTimeout(room.hostGraceTimer);
        room.hostGraceTimer = setTimeout(() => promoteRoomHost(room, client.userId), 15000);
        if (room.hostGraceTimer.unref) room.hostGraceTimer.unref();
    }
    if (!room.clients.size) {
        clearTimeout(room.cleanupTimer);
        room.cleanupTimer = setTimeout(() => { if (!room.clients.size) rooms.delete(room.code); }, 60000);
        if (room.cleanupTimer.unref) room.cleanupTimer.unref();
    } else {
        clearTimeout(room.cleanupTimer);
        room.cleanupTimer = null;
    }
    roomSend(room, 'presence', roomPresence(room));
}

// Start a room. The caller becomes the host.
app.post('/api/rooms', auth, (req, res) => {
    const code = makeRoomCode();
    if (!code) return res.status(500).json({ success: false, message: 'Could not start a room. Try again.' });
    const hostId = String(req.user._id);
    const room = {
        code,
        hostId,
        hostName: userName(req.user),
        clients: new Set(),
        messages: [],
        state: { song: null, queue: [], queueIndex: -1, playing: false, position: 0, updatedAt: Date.now(), seq: 0 },
        game: { round: 0, status: 'idle', prompt: '', options: [], correctIndex: -1, songTitle: '', answers: {}, scores: {}, startedAt: 0 },
        createdAt: Date.now(),
        hostGraceTimer: null,
        cleanupTimer: null
    };
    rooms.set(code, room);
    res.status(201).json({ success: true, data: roomPublicState(room) });
});

// Room info (used to check a code before joining)
app.get('/api/rooms/:code', auth, (req, res) => {
    const room = rooms.get(roomCode(req.params.code));
    if (!room) return res.status(404).json({ success: false, message: 'Room not found. Check the code.' });
    res.json({ success: true, data: roomPublicState(room) });
});

// Live updates for a room (Server-Sent Events). EventSource cannot send headers,
// so the login token goes in the query string.
app.get('/api/rooms/:code/events', async (req, res) => {
    try {
        const room = rooms.get(roomCode(req.params.code));
        if (!room) return res.status(404).json({ success: false, message: 'Room not found. Check the code.' });
        const token = String(req.query.token || '');
        if (!token) return res.status(401).json({ success: false, message: 'No token' });
        let user = null;
        try {
            const decoded = jwt.verify(token, JWT_SECRET);
            user = await User.findById(decoded.userId);
        } catch (e) { /* bad token */ }
        if (!user) return res.status(401).json({ success: false, message: 'Session expired. Please login again.' });

        res.writeHead(200, {
            'Content-Type': 'text/event-stream',
            'Cache-Control': 'no-cache, no-transform',
            'Connection': 'keep-alive',
            'X-Accel-Buffering': 'no'
        });
        res.write('retry: 3000\n\n');

        const client = { res, userId: String(user._id), name: userName(user) };
        room.clients.add(client);
        if (room.cleanupTimer) { clearTimeout(room.cleanupTimer); room.cleanupTimer = null; }
        if (room.hostId === client.userId && room.hostGraceTimer) {
            clearTimeout(room.hostGraceTimer);
            room.hostGraceTimer = null;
        }
        res.write(`event: init\ndata: ${JSON.stringify(roomPublicState(room))}\n\n`);
        roomSend(room, 'presence', roomPresence(room));

        const ping = setInterval(() => {
            try { res.write(': ping\n\n'); } catch (e) { /* ignore */ }
        }, 20000);
        if (ping.unref) ping.unref();

        const cleanup = () => {
            clearInterval(ping);
            dropRoomClient(room, client);
        };
        req.on('close', cleanup);
        res.on('error', cleanup);
    } catch (error) {
        console.error('Room events error:', error.message);
        if (!res.headersSent) res.status(500).json({ success: false, message: 'Server error' });
        else res.end();
    }
});

// Host sends the playback state. Every member gets it right away.
app.post('/api/rooms/:code/state', auth, (req, res) => {
    const room = rooms.get(roomCode(req.params.code));
    if (!room) return res.status(404).json({ success: false, message: 'Room not found. Check the code.' });
    if (String(req.user._id) !== room.hostId) {
        return res.status(403).json({ success: false, message: 'Only the host can control playback.' });
    }
    const body = req.body || {};
    const prev = room.state;
    const queue = Array.isArray(body.queue) ? body.queue.slice(0, 100).map(cleanRoomSong).filter(Boolean) : prev.queue;
    let queueIndex = Number.isInteger(body.queueIndex) ? body.queueIndex : prev.queueIndex;
    if (!queue.length) queueIndex = -1;
    else queueIndex = Math.max(0, Math.min(queueIndex, queue.length - 1));
    const song = body.song === undefined ? prev.song : cleanRoomSong(body.song);
    const position = Math.max(0, Math.min(Number(body.position) || 0, 36000));
    room.state = {
        song,
        queue,
        queueIndex,
        playing: !!body.playing && !!song,
        position,
        updatedAt: Date.now(),
        seq: (prev.seq || 0) + 1
    };
    roomSend(room, 'state', { state: room.state, serverNow: Date.now() });
    res.json({ success: true, data: { state: room.state, serverNow: Date.now() } });
});

// Chat message
app.post('/api/rooms/:code/chat', auth, (req, res) => {
    const room = rooms.get(roomCode(req.params.code));
    if (!room) return res.status(404).json({ success: false, message: 'Room not found. Check the code.' });
    const text = String((req.body && req.body.text) || '').replace(/\s+/g, ' ').trim().slice(0, 400);
    if (!text) return res.status(400).json({ success: false, message: 'Type a message first' });
    const message = {
        id: `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
        userId: String(req.user._id),
        name: userName(req.user),
        text,
        at: Date.now()
    };
    room.messages.push(message);
    if (room.messages.length > 100) room.messages.splice(0, room.messages.length - 100);
    roomSend(room, 'chat', { message, serverNow: Date.now() });
    res.json({ success: true, data: { message, serverNow: Date.now() } });
});

// Listening game: the host starts a round about the song that is playing.
app.post('/api/rooms/:code/game/start', auth, async (req, res) => {
    const room = rooms.get(roomCode(req.params.code));
    if (!room) return res.status(404).json({ success: false, message: 'Room not found. Check the code.' });
    if (String(req.user._id) !== room.hostId) {
        return res.status(403).json({ success: false, message: 'Only the host can start a game round.' });
    }
    try {
        const built = await buildRoomGameQuestion(room);
        if (built.error) return res.status(400).json({ success: false, message: built.error });
        if (rooms.get(room.code) !== room) return res.status(404).json({ success: false, message: 'Room not found. Check the code.' });
        const prev = room.game;
        room.game = {
            round: prev.round + 1,
            status: 'question',
            prompt: built.question.prompt,
            options: built.question.options,
            correctIndex: built.question.correctIndex,
            songTitle: built.question.songTitle,
            answers: {},
            scores: prev.scores,
            startedAt: Date.now()
        };
        const game = roomGamePublic(room);
        roomSend(room, 'game', { game, serverNow: Date.now() });
        res.json({ success: true, data: { game, serverNow: Date.now() } });
    } catch (error) {
        console.error('Room game start error:', error.message);
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// A room member sends one answer.
app.post('/api/rooms/:code/game/answer', auth, (req, res) => {
    const room = rooms.get(roomCode(req.params.code));
    if (!room) return res.status(404).json({ success: false, message: 'Room not found. Check the code.' });
    const g = room.game;
    if (g.status !== 'question') return res.status(400).json({ success: false, message: 'No question is open right now.' });
    const uid = String(req.user._id);
    if (g.answers[uid]) return res.status(400).json({ success: false, message: 'You already answered this round.' });
    const index = Number(req.body && req.body.index);
    if (!Number.isInteger(index) || index < 0 || index >= g.options.length) {
        return res.status(400).json({ success: false, message: 'Pick one answer.' });
    }
    g.answers[uid] = { index, name: userName(req.user), at: Date.now() };
    const members = roomMembers(room);
    if (members.length && members.every(m => g.answers[m.id])) revealRoomGame(room);
    else roomSend(room, 'game', { game: roomGamePublic(room), serverNow: Date.now() });
    res.json({ success: true, data: { game: roomGamePublic(room), serverNow: Date.now() } });
});

// The host can show the answer before everyone has answered.
app.post('/api/rooms/:code/game/reveal', auth, (req, res) => {
    const room = rooms.get(roomCode(req.params.code));
    if (!room) return res.status(404).json({ success: false, message: 'Room not found. Check the code.' });
    if (String(req.user._id) !== room.hostId) {
        return res.status(403).json({ success: false, message: 'Only the host can reveal answers.' });
    }
    if (!revealRoomGame(room)) {
        if (room.game.status === 'reveal') {
            return res.json({ success: true, data: { game: roomGamePublic(room), serverNow: Date.now() } });
        }
        return res.status(400).json({ success: false, message: 'Start a round first.' });
    }
    res.json({ success: true, data: { game: roomGamePublic(room), serverNow: Date.now() } });
});

// Leave a room. If the host leaves, the next friend becomes the host.
app.post('/api/rooms/:code/leave', auth, (req, res) => {
    const room = rooms.get(roomCode(req.params.code));
    if (!room) return res.json({ success: true });
    const uid = String(req.user._id);
    let removed = false;
    for (const c of [...room.clients]) {
        if (c.userId !== uid) continue;
        room.clients.delete(c);
        removed = true;
        try {
            c.res.write(`event: left\ndata: ${JSON.stringify({ text: 'You left the room' })}\n\n`);
            c.res.end();
        } catch (e) { /* ignore */ }
    }
    if (removed) {
        if (room.hostId === uid && ![...room.clients].some(c => c.userId === uid)) {
            const next = room.clients.values().next().value;
            if (next) { room.hostId = next.userId; room.hostName = next.name; }
        }
        if (!room.clients.size) {
            clearTimeout(room.hostGraceTimer);
            clearTimeout(room.cleanupTimer);
            rooms.delete(room.code);
        } else {
            roomSend(room, 'presence', roomPresence(room));
        }
    }
    res.json({ success: true });
});

// Start Server
app.listen(PORT, '0.0.0.0', async () => {
    console.log(`🎵 Harmony Music Server running on http://localhost:${PORT}`);
    // Show the address that phones and other devices on the same Wi-Fi can use.
    try {
        for (const list of Object.values(os.networkInterfaces())) {
            for (const ni of list || []) {
                if (ni.family === 'IPv4' && !ni.internal) {
                    console.log(`📱 Open on other devices: http://${ni.address}:${PORT}`);
                }
            }
        }
    } catch (e) { /* address list is optional */ }
    console.log(`🔗 Register → POST /api/auth/register`);
    console.log(`🔗 Login    → POST /api/auth/login`);

    // Always sync seed data so fixed media paths replace old broken ones
    await seedSongs();
    await seedAdmin();
    // Add or update YouTube songs in the library (runs in the background)
    syncYoutubeCatalog().catch(e => console.error('YouTube catalog startup error:', e.message));
    // Fetch real synced lyrics in the background (does not block the server)
    enrichLyrics().catch(e => console.error('Lyrics background load error:', e.message));
});
