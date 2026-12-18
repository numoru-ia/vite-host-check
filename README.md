# vite-host-check

Finds Vite versions affected by **[GHSA-p4f5-76q4-ffq7](https://github.com/advisories/GHSA-p4f5-76q4-ffq7)
(CVE-2026-140097)**, remote code execution in a Vite dev server exposed to the network, and the places
where your projects expose the dev server (`--host`, `server.host`). Offline; it never runs anything.

Companion to the Numoru article
[«Vite --host: la RCE del servidor de desarrollo que CISA ya da por explotada»](https://numoru.com/en/contributions/vite-host-rce-explotada-agentes).

## Why

The [Vite advisory](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7) says only
apps that explicitly expose the dev server to the network, with `--host` or the `server.host` option,
are affected. Fixed releases (6.4.6, 7.3.8, 8.1.7, 8.2.5, 8.3.7) came out on 2026-11-09. CISA added the
CVE to its [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
on 2026-12-11; the GitHub Advisory Database entry that `npm audit` and Dependabot read was published on
2026-12-16.

`npm audit` tells you the version is affected. It does not tell you whether the dev server is on the
network, which is what decides if the bug is reachable. `--host` is common in containers,
devcontainers, remote sandboxes and in instruction files for coding agents (`AGENTS.md`, `CLAUDE.md`).
This tool puts both facts side by side.

## What it checks

- **Versions** of `vite` and `vite-plus` in `package-lock.json`/`npm-shrinkwrap.json` (v1-v3),
  `pnpm-lock.yaml`, `yarn.lock` (classic and berry), `bun.lock`, and `node_modules/<pkg>/package.json`.
- **Exposure**: `package.json` scripts that run `vite` with `--host` (no value or a non-loopback
  value), `vite.config.*` with `host: true`, `'0.0.0.0'` or `'::'`, and lines that mention `vite` with
  `--host` in Dockerfiles, compose files, `devcontainer.json`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`,
  `.cursorrules`, Makefiles, Procfiles, justfiles and shell scripts. `--host localhost` and
  `--host 127.0.0.1` do not count.
- Skips `node_modules` (except for the installed version), `.git`, `dist`, `build`, `vendor`.

An exposure counts for a version when it is in the same project, or in a directory above or below it
(a root Dockerfile in a monorepo).

| Status | Meaning |
|---|---|
| `exposed-vulnerable` | Affected version and the project exposes the dev server. Update now, and check that host for compromise. |
| `vulnerable` | Affected version, no exposure found. Update anyway: exposure can come from a command line nobody wrote down. |
| `exposed` | Exposure with no affected version found. Not this CVE, but the class of bug: CVE-2025-31125 was also in KEV and also only hit `--host`. |

## Usage

```sh
go install github.com/numoru-ia/vite-host-check/cmd/vite-host-check@latest

vite-host-check                 # current directory
vite-host-check ~/code/*        # several repos
vite-host-check -ci .           # exit 2 if an affected version is found
vite-host-check -md . > out.md  # Markdown table
vite-host-check -ranges         # the affected ranges it uses
```

## Limits

- Static text matching: an exposure built at runtime (an env var, a wrapper script outside the repo,
  a platform that adds `--host` for you) is not seen, and a commented line in a Dockerfile counts.
- It does not check whether a port is actually reachable, and it does not detect exploitation.
- The ranges are a snapshot of the advisory as of 2026-12-18; `npm audit` remains the source for
  everything else.

## Demo

```sh
go build -o bin/ ./cmd/...
./examples/demo.sh
```

## License

Apache 2.0. See `LICENSE` and `NOTICE`. Not affiliated with the Vite project, VoidZero, GitHub or CISA.
