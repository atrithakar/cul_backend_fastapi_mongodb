# CUL Backend (TypeScript Rewrite)

Express 5 + TypeScript + PostgreSQL + EJS rewrite of the Project CUL module registry backend.

## Prerequisites

- Node.js `>= 22.0.0` and npm
- Docker & Docker Compose (for local PostgreSQL)

## Development Setup

```bash
cd rewrite
npm install
cp .env.example .env
```

Start PostgreSQL with Docker Compose (bound to `127.0.0.1:5432` for **local development only** — do not use `docker-compose.yml` in production), apply migrations, and launch the dev server:

```bash
sudo systemctl start docker   # if the Docker daemon is not running
sudo docker compose up -d
npm run migrate
npm run dev
```

The server listens on `http://localhost:8000` by default.

## Scripts

| Script | Purpose |
| --- | --- |
| `npm run dev` | Start development server with `tsx watch` |
| `npm run build` | Compile TypeScript into `dist/` |
| `npm start` | Run compiled `dist/index.js` |
| `npm run migrate` | Apply pending SQL migrations in `migrations/` |
| `npm run typecheck` | Run `tsc --noEmit` |
| `npm test` | Run unit and HTTP route tests (in-memory repositories) |
| `npm run test:integration` | Run PostgreSQL integration tests |

## Running Tests

Unit and route tests run without a database using in-memory repository doubles:

```bash
npm test
```

PostgreSQL integration tests live under `tests/integration/` and are excluded from `npm test`. Each run creates a temporary schema, applies migrations via `runMigrations`, and drops the schema afterward. To run them against your local Docker Postgres instance:

```bash
DATABASE_URL_TEST=postgresql://cul:cul_dev_password@localhost:5432/cul_db npm run test:integration
```

If `DATABASE_URL_TEST` is unset, `npm run test:integration` skips the suite with a warning.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `NODE_ENV` | `development` | `development`, `test`, or `production` |
| `PORT` | `8000` | HTTP port to listen on |
| `DATABASE_URL` | — | PostgreSQL connection string (required in production and to run migrations/server) |
| `DATABASE_URL_TEST` | — | PostgreSQL connection string for `npm run test:integration` |
| `CSRF_SECRET` | Random in dev | 32+ char secret for HMAC CSRF tokens (required in production) |
| `SESSION_TTL_DAYS` | `15` | Session lifetime in days (1–90) |
| `COOKIE_SECURE` | `false` | Set `Secure` cookie flag (always `true` in production) |
| `TRUST_PROXY` | `false` | `false` or a non-negative integer hop count (e.g. `1`); literal `true` is rejected |
| `MAX_UPLOAD_BYTES` | `10485760` | Maximum upload body size in bytes (10 MiB default, minimum `1024`) |
| `PWNED_PASSWORDS_CHECK` | `true` in prod, `false` otherwise | Query HIBP range API on signup (fails open on errors/timeouts) |
