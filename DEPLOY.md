# Deploy Harmony Music

The backend serves the frontend. You deploy one Node.js app.

## 1. Make a cloud database (needed)

The app needs a MongoDB database that the server can reach.

1. Make a free account at https://www.mongodb.com/cloud/atlas
2. Make a free cluster.
3. In **Database Access**, add a user with a password.
4. In **Network Access**, allow access from `0.0.0.0/0` (your host uses changing IPs).
5. Copy the connection string and put `/harmony` before the `?` in it.
   Example: `mongodb+srv://user:pass@cluster0.xxxx.mongodb.net/harmony?retryWrites=true&w=majority`

## 2. Deploy on Render (free)

1. Push this project to a GitHub repo. Do **not** commit `backend/.env`.
2. On https://render.com: **New > Blueprint**, pick your repo.
3. Render reads `render.yaml`. It asks for these values:
   - `MONGODB_URI`: your database link from step 1.
   - `AI_API_KEY`: your Groq key.
   - `ADMIN_PASSWORD`: a new admin password. Do not keep `Admin@123`.
4. Click **Apply**. Render builds and starts the app.
5. Open the site link. Check `/api/health` shows `Harmony Server is running`.

Render makes `JWT_SECRET` for you. Free apps sleep after 15 minutes without visits and start again on the next visit.

The first admin login is `ADMIN_EMAIL` (default `admin@harmony.com`) with your `ADMIN_PASSWORD`.

## Other hosts (Docker, Railway, Fly.io, VPS)

Build from the project root:

```bash
docker build -f backend/Dockerfile -t harmony .
docker run -p 5000:5000 --env-file backend/.env harmony
```

Set these environment variables on the host:

| Name | What it is |
| --- | --- |
| `MONGODB_URI` | Cloud MongoDB link |
| `JWT_SECRET` | Long random text for login tokens |
| `AI_API_KEY` | Groq key |
| `AI_MODEL` | `openai/gpt-oss-20b` |
| `AI_BASE_URL` | `https://api.groq.com/openai/v1` |
| `ADMIN_EMAIL` | First admin email |
| `ADMIN_PASSWORD` | First admin password |
| `PORT` | Hosts set this. Local default is `5000`. |

Do not set `PORT` yourself on Render. It sets `PORT` for you.

## Check before you make it public

- Start with `npm start` in `backend` and open the site.
- Log in as admin and change the admin password.
- Check the chatbot gives AI replies (`source: "ai"` in `/api/chatbot`).
- The old `backend/uploads/songs` MP3 files are not deployed. The app streams songs from YouTube.
