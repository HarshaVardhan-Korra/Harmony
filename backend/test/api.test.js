// Simple API checks for the Harmony backend.
// Run with: npm test
// This starts the server on a separate port and test database.

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const path = require('node:path');

const PORT = 5099;
const BASE = `http://127.0.0.1:${PORT}`;
const DB_URI = 'mongodb://localhost:27017/harmony_test_suite';

let child;
let userToken = '';
let adminToken = '';
const testEmail = `test_${Date.now()}@example.com`;
const testPassword = 'Test@12345';

async function waitForServer() {
    for (let i = 0; i < 60; i++) {
        try {
            const r = await fetch(`${BASE}/api/health`);
            if (r.ok) return;
        } catch (e) { /* server is still starting */ }
        await new Promise(r => setTimeout(r, 300));
    }
    throw new Error('The test server did not start');
}

async function request(method, url, body, token) {
    const headers = { 'Content-Type': 'application/json' };
    if (token) headers.Authorization = `Bearer ${token}`;
    const res = await fetch(`${BASE}${url}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body)
    });
    let data = {};
    try { data = await res.json(); } catch (e) { /* no body */ }
    return { status: res.status, data };
}

before(async () => {
    child = spawn(process.execPath, ['server.js'], {
        cwd: path.join(__dirname, '..'),
        env: { ...process.env, PORT: String(PORT), MONGODB_URI: DB_URI },
        stdio: 'ignore'
    });
    await waitForServer();
});

after(async () => {
    if (child) {
        child.kill();
        await new Promise(r => setTimeout(r, 400));
    }
    try {
        const mongoose = require('mongoose');
        await mongoose.connect(DB_URI);
        await mongoose.connection.dropDatabase();
        await mongoose.disconnect();
    } catch (e) { /* cleanup is best effort */ }
});

test('health check answers', async () => {
    const { status, data } = await request('GET', '/api/health');
    assert.strictEqual(status, 200);
    assert.match(String(data.message || ''), /running/i);
});

test('songs list loads', async () => {
    const { status, data } = await request('GET', '/api/songs');
    assert.strictEqual(status, 200);
    assert.strictEqual(data.success, true);
    assert.ok(Array.isArray(data.data.songs));
});

test('register checks email and password', async () => {
    const missing = await request('POST', '/api/auth/register', { email: testEmail });
    assert.strictEqual(missing.status, 400);
    const shortPass = await request('POST', '/api/auth/register', { email: testEmail, password: '123' });
    assert.strictEqual(shortPass.status, 400);
});

test('register and login a user', async () => {
    const reg = await request('POST', '/api/auth/register', { name: 'Test User', email: testEmail, password: testPassword });
    assert.strictEqual(reg.status, 201);
    assert.strictEqual(reg.data.success, true);
    assert.ok(reg.data.data.token);

    const wrong = await request('POST', '/api/auth/login', { email: testEmail, password: 'wrong-password' });
    assert.strictEqual(wrong.status, 400);

    const login = await request('POST', '/api/auth/login', { email: testEmail, password: testPassword });
    assert.strictEqual(login.status, 200);
    assert.strictEqual(login.data.success, true);
    userToken = login.data.data.token;
    assert.ok(userToken);
});

test('admin login gives admin access only to admins', async () => {
    const login = await request('POST', '/api/auth/login', { email: 'admin@harmony.com', password: 'Admin@123' });
    assert.strictEqual(login.status, 200);
    adminToken = login.data.data.token;
    assert.strictEqual(login.data.data.user.role, 'admin');

    const adminStats = await request('GET', '/api/admin/stats', undefined, adminToken);
    assert.strictEqual(adminStats.status, 200);
    assert.strictEqual(adminStats.data.success, true);

    const userStats = await request('GET', '/api/admin/stats', undefined, userToken);
    assert.strictEqual(userStats.status, 403);
});

test('favorites and playlists are saved on the server', async () => {
    const noAuth = await request('GET', '/api/user/library');
    assert.strictEqual(noAuth.status, 401);

    const empty = await request('GET', '/api/user/library', undefined, userToken);
    assert.strictEqual(empty.status, 200);
    assert.deepStrictEqual(empty.data.data.favorites, []);
    assert.deepStrictEqual(empty.data.data.playlists, []);

    const song = {
        _id: 'test_song_1',
        title: 'Test Song',
        artist: 'Test Artist',
        cover: 'https://example.com/cover.jpg',
        audioUrl: '/uploads/songs/test.mp3',
        duration: 180,
        source: 'local'
    };
    const save = await request('PUT', '/api/user/library', {
        favorites: [song],
        playlists: [{ name: 'My Playlist', songs: [song] }]
    }, userToken);
    assert.strictEqual(save.status, 200);
    assert.strictEqual(save.data.success, true);

    const loaded = await request('GET', '/api/user/library', undefined, userToken);
    assert.strictEqual(loaded.data.data.favorites.length, 1);
    assert.strictEqual(loaded.data.data.favorites[0].title, 'Test Song');
    assert.strictEqual(loaded.data.data.playlists.length, 1);
    assert.strictEqual(loaded.data.data.playlists[0].name, 'My Playlist');
    assert.strictEqual(loaded.data.data.playlists[0].songs.length, 1);
});

test('mood check saves the last mood and needs a query', async () => {
    const noAuth = await request('POST', '/api/mood', { mood: 'Happy', query: 'happy songs' });
    assert.strictEqual(noAuth.status, 401);

    const missing = await request('POST', '/api/mood', { mood: 'Happy' }, userToken);
    assert.strictEqual(missing.status, 400);

    const save = await request('POST', '/api/mood', { mood: 'Happy', query: 'happy songs' }, userToken);
    assert.strictEqual(save.status, 200);
    assert.strictEqual(save.data.success, true);

    const noQuery = await request('GET', '/api/mood/songs');
    assert.strictEqual(noQuery.status, 400);
});

test('search needs a query', async () => {
    const noQuery = await request('GET', '/api/youtube/search');
    assert.strictEqual(noQuery.status, 400);
});

test('chatbot needs login and a message', async () => {
    const noAuth = await request('POST', '/api/chatbot', { message: 'hello' });
    assert.strictEqual(noAuth.status, 401);

    const missing = await request('POST', '/api/chatbot', { message: '   ' }, userToken);
    assert.strictEqual(missing.status, 400);

    const greeting = await request('POST', '/api/chatbot', { message: 'hello' }, userToken);
    assert.strictEqual(greeting.status, 200);
    assert.strictEqual(greeting.data.success, true);
    assert.ok(typeof greeting.data.data.reply === 'string' && greeting.data.data.reply.length > 0);
    assert.ok(Array.isArray(greeting.data.data.songs));
});

test('chatbot gives short friendly replies for common messages', async () => {
    const hi = await request('POST', '/api/chatbot', { message: 'hi' }, userToken);
    assert.strictEqual(hi.status, 200);
    assert.match(hi.data.data.reply, /Harmony AI/i);

    const thanks = await request('POST', '/api/chatbot', { message: 'thanks' }, userToken);
    assert.strictEqual(thanks.status, 200);
    assert.match(thanks.data.data.reply, /welcome/i);

    const withHistory = await request('POST', '/api/chatbot', {
        message: 'hello',
        history: [
            { role: 'user', content: 'I like lofi songs' },
            { role: 'assistant', content: 'Try lofi songs for study.' },
            { role: 'user', content: '' }
        ]
    }, userToken);
    assert.strictEqual(withHistory.status, 200);
    assert.ok(withHistory.data.data.reply.length > 0);
});

test('chatbot replies to a song request with playable song data', async () => {
    const res = await request('POST', '/api/chatbot', { message: 'play lofi songs' }, userToken);
    assert.strictEqual(res.status, 200);
    assert.strictEqual(res.data.success, true);
    const { reply, songs, source, aiEnabled } = res.data.data;
    assert.ok(typeof reply === 'string' && reply.length > 0);
    assert.ok(Array.isArray(songs));
    for (const song of songs) {
        assert.ok(song.title);
        assert.ok(song.videoId || song.youtubeId || song.audioUrl);
    }
    assert.ok(source === 'ai' || source === 'local');
    assert.strictEqual(aiEnabled, source === 'ai');
    assert.strictEqual(typeof aiEnabled, 'boolean');
});

// Open a live room event stream and wait for named events.
function connectEvents(code, accessToken) {
    const controller = new AbortController();
    let buffer = '';
    let closed = false;
    const waiters = [];
    const flush = () => {
        for (let i = waiters.length - 1; i >= 0; i--) {
            if (waiters[i]()) waiters.splice(i, 1);
        }
    };
    const ready = fetch(`${BASE}/api/rooms/${code}/events?token=${encodeURIComponent(accessToken)}`, { signal: controller.signal })
        .then(async (res) => {
            if (!res.ok || !res.body) throw new Error('Room events failed: ' + res.status);
            const reader = res.body.getReader();
            const decoder = new TextDecoder();
            (async () => {
                try {
                    while (!closed) {
                        const { value, done } = await reader.read();
                        if (done) break;
                        buffer += decoder.decode(value, { stream: true });
                        flush();
                    }
                } catch (e) { /* stream stopped */ }
            })();
        });
    const waitFor = (event) => ready.then(() => new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('Timeout waiting for room event: ' + event)), 4000);
        const check = () => {
            const marker = `event: ${event}\n`;
            const start = buffer.indexOf(marker);
            if (start === -1) return false;
            const end = buffer.indexOf('\n\n', start);
            if (end === -1) return false;
            const block = buffer.slice(start, end);
            buffer = buffer.slice(end + 2);
            const line = block.split('\n').find(l => l.startsWith('data: '));
            clearTimeout(timer);
            resolve(line ? JSON.parse(line.slice(6)) : null);
            return true;
        };
        if (check()) return;
        waiters.push(check);
    }));
    return { waitFor, close: () => { closed = true; controller.abort(); } };
}

test('rooms: create, live sync, chat and leave', async () => {
    const friendEmail = `room_${Date.now()}@example.com`;
    const reg = await request('POST', '/api/auth/register', { name: 'Room Friend', email: friendEmail, password: testPassword });
    assert.strictEqual(reg.status, 201);
    const friendToken = reg.data.data.token;
    const friendId = String(reg.data.data.user.id);

    const noAuth = await request('POST', '/api/rooms');
    assert.strictEqual(noAuth.status, 401);

    const created = await request('POST', '/api/rooms', undefined, userToken);
    assert.strictEqual(created.status, 201);
    assert.strictEqual(created.data.success, true);
    const room = created.data.data;
    assert.match(room.code, /^[A-Z2-9]{6}$/);
    assert.strictEqual(room.state.playing, false);
    assert.ok(room.members.some(m => m.isHost));

    const missing = await request('GET', '/api/rooms/ZZZZZZ', undefined, userToken);
    assert.strictEqual(missing.status, 404);
    const unknownEvents = await fetch(`${BASE}/api/rooms/ZZZZZZ/events?token=${encodeURIComponent(friendToken)}`);
    assert.strictEqual(unknownEvents.status, 404);
    const noTokenEvents = await fetch(`${BASE}/api/rooms/${room.code}/events`);
    assert.strictEqual(noTokenEvents.status, 401);

    const info = await request('GET', `/api/rooms/${room.code}`, undefined, friendToken);
    assert.strictEqual(info.status, 200);
    assert.strictEqual(info.data.data.code, room.code);

    // The game needs a playing song before a round can start.
    const earlyGame = await request('POST', `/api/rooms/${room.code}/game/start`, undefined, userToken);
    assert.strictEqual(earlyGame.status, 400);

    const host = connectEvents(room.code, userToken);
    const guest = connectEvents(room.code, friendToken);
    try {
        const guestInit = await guest.waitFor('init');
        assert.strictEqual(guestInit.code, room.code);
        assert.ok(guestInit.members.some(m => m.id === friendId));
        await host.waitFor('init');

        // The host controls playback. The friend gets the new state live.
        const song = { _id: 'yt_abc123', youtubeId: 'abc123', title: 'Sync Song', artist: 'Sync Artist', duration: 200 };
        const liveState = guest.waitFor('state');
        const pushed = await request('POST', `/api/rooms/${room.code}/state`, {
            song, queue: [song], queueIndex: 0, playing: true, position: 12
        }, userToken);
        assert.strictEqual(pushed.status, 200);
        assert.strictEqual(pushed.data.data.state.seq, 1);
        const stateEvent = await liveState;
        assert.strictEqual(stateEvent.state.song.title, 'Sync Song');
        assert.strictEqual(stateEvent.state.playing, true);
        assert.strictEqual(stateEvent.state.queueIndex, 0);
        assert.ok(stateEvent.state.updatedAt > 0);

        const blocked = await request('POST', `/api/rooms/${room.code}/state`, { playing: false }, friendToken);
        assert.strictEqual(blocked.status, 403);

        // Chat goes to every member.
        const emptyChat = await request('POST', `/api/rooms/${room.code}/chat`, { text: '   ' }, friendToken);
        assert.strictEqual(emptyChat.status, 400);
        const liveChat = guest.waitFor('chat');
        const sent = await request('POST', `/api/rooms/${room.code}/chat`, { text: 'hello room' }, userToken);
        assert.strictEqual(sent.status, 200);
        const chatEvent = await liveChat;
        assert.strictEqual(chatEvent.message.text, 'hello room');
        assert.strictEqual(chatEvent.message.name, 'Test User');

        const afterChat = await request('GET', `/api/rooms/${room.code}`, undefined, friendToken);
        assert.strictEqual(afterChat.data.data.messages.at(-1).text, 'hello room');
        assert.strictEqual(afterChat.data.data.state.song.title, 'Sync Song');

        // The listening game: the host starts a round about the song that is playing.
        const quizQueue = [
            song,
            { _id: 'yt_q2', youtubeId: 'q2', title: 'Second Song', artist: 'Second Artist', duration: 180 },
            { _id: 'yt_q3', youtubeId: 'q3', title: 'Third Song', artist: 'Third Artist', duration: 180 },
            { _id: 'yt_q4', youtubeId: 'q4', title: 'Fourth Song', artist: 'Fourth Artist', duration: 180 }
        ];
        await request('POST', `/api/rooms/${room.code}/state`, { song, queue: quizQueue, queueIndex: 0, playing: true, position: 20 }, userToken);

        const guestStart = guest.waitFor('game');
        const blockedStart = await request('POST', `/api/rooms/${room.code}/game/start`, undefined, friendToken);
        assert.strictEqual(blockedStart.status, 403);
        const started = await request('POST', `/api/rooms/${room.code}/game/start`, undefined, userToken);
        assert.strictEqual(started.status, 200);
        const round1 = started.data.data.game;
        assert.strictEqual(round1.status, 'question');
        assert.strictEqual(round1.round, 1);
        assert.strictEqual(round1.options.length, 4);
        assert.strictEqual(round1.correctIndex, undefined);
        assert.strictEqual(new Set(round1.options).size, 4);
        const startEvent = await guestStart;
        assert.strictEqual(startEvent.game.status, 'question');
        assert.strictEqual(startEvent.game.correctIndex, undefined);

        const guestAnswer = await request('POST', `/api/rooms/${room.code}/game/answer`, { index: 0 }, friendToken);
        assert.strictEqual(guestAnswer.status, 200);
        assert.strictEqual(guestAnswer.data.data.game.status, 'question');
        assert.strictEqual(guestAnswer.data.data.game.correctIndex, undefined);
        assert.strictEqual(guestAnswer.data.data.game.answers[friendId], true);
        assert.strictEqual(guestAnswer.data.data.game.choices[friendId], undefined);
        const liveQuestion = await guest.waitFor('game');
        assert.strictEqual(liveQuestion.game.status, 'question');

        const doubleAnswer = await request('POST', `/api/rooms/${room.code}/game/answer`, { index: 1 }, friendToken);
        assert.strictEqual(doubleAnswer.status, 400);
        const badAnswer = await request('POST', `/api/rooms/${room.code}/game/answer`, { index: 9 }, userToken);
        assert.strictEqual(badAnswer.status, 400);

        // The last answer reveals the result and adds the score.
        const guestReveal = guest.waitFor('game');
        const hostAnswer = await request('POST', `/api/rooms/${room.code}/game/answer`, { index: 1 }, userToken);
        assert.strictEqual(hostAnswer.status, 200);
        const revealed = hostAnswer.data.data.game;
        assert.strictEqual(revealed.status, 'reveal');
        assert.ok(revealed.correctIndex >= 0 && revealed.correctIndex < 4);
        assert.strictEqual(revealed.choices[friendId], 0);
        assert.strictEqual(revealed.answers[friendId], true);
        const revealEvent = await guestReveal;
        assert.strictEqual(revealEvent.game.status, 'reveal');
        assert.strictEqual(revealEvent.game.correctIndex, revealed.correctIndex);
        const friendScore = revealed.scores.find(s => s.id === friendId);
        assert.ok(friendScore);
        assert.strictEqual(friendScore.points, revealed.correctIndex === 0 ? 10 : 0);

        // Round 2: the host can reveal early and keeps the score.
        const round2 = await request('POST', `/api/rooms/${room.code}/game/start`, undefined, userToken);
        assert.strictEqual(round2.status, 200);
        assert.strictEqual(round2.data.data.game.round, 2);
        assert.strictEqual(round2.data.data.game.status, 'question');
        assert.ok(round2.data.data.game.scores.some(s => s.id === friendId));
        const revealBlocked = await request('POST', `/api/rooms/${room.code}/game/reveal`, undefined, friendToken);
        assert.strictEqual(revealBlocked.status, 403);
        const earlyReveal = await request('POST', `/api/rooms/${room.code}/game/reveal`, undefined, userToken);
        assert.strictEqual(earlyReveal.status, 200);
        assert.strictEqual(earlyReveal.data.data.game.status, 'reveal');
        const afterGame = await request('GET', `/api/rooms/${room.code}`, undefined, friendToken);
        assert.strictEqual(afterGame.data.data.game.round, 2);
        assert.strictEqual(afterGame.data.data.game.status, 'reveal');

        // A friend who leaves is removed. The host stays.
        const left = await request('POST', `/api/rooms/${room.code}/leave`, undefined, friendToken);
        assert.strictEqual(left.status, 200);
        await new Promise(r => setTimeout(r, 200));
        const afterLeave = await request('GET', `/api/rooms/${room.code}`, undefined, userToken);
        assert.strictEqual(afterLeave.status, 200);
        assert.strictEqual(afterLeave.data.data.members.some(m => m.id === friendId), false);
        assert.ok(afterLeave.data.data.members.some(m => m.isHost));
    } finally {
        guest.close();
        host.close();
    }
});
