# LexVault frontend

This React and TypeScript application uses Vite. The project overview,
installation, configuration, role permissions, API, and security limitations
are documented in the repository [README](../README.md).

From this directory:

```sh
if [ ! -e .env.local ]; then cp .env.example .env.local; else printf '%s\n' '.env.local already exists; leaving it unchanged.'; fi
npm ci
npm run dev
```

Set `VITE_API_URL` in `.env.local` if the FastAPI server is not available at
`http://localhost:8000`. Run `npm run build` to type-check and produce a
production build.
