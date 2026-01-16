# Retro Video Game Exchange API

## Setup

```bash
bun install
```

## Run

```bash
bun run start
```

Optional environment variables:

- `PORT` (default 3000)
- `JWT_SECRET`

## Docs

OpenAPI docs: `http://localhost:3000/docs`

## Auth

Use `POST /auth/login` to get a Bearer token, then send `Authorization: Bearer <token>` for all other endpoints except `POST /users`.
# distributed-systems-lab-1
