<div align="center">

# 🛡️ npm-guard

**Find out whether an npm dependency looks malicious _before_ it runs on your machine.**

Local, open, no account needed. On every pull request, it comments only on what your dependencies changed.

[![CI](https://github.com/lucasschiavo95/npm-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/lucasschiavo95/npm-guard/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@lucasschiavo95/npm-guard.svg)](https://www.npmjs.com/package/@lucasschiavo95/npm-guard)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Node.js >= 18](https://img.shields.io/badge/node-%3E%3D18-brightgreen)
![Runtime dependencies: 3](https://img.shields.io/badge/runtime%20dependencies-3-blue)

[Português](README.md) · **English**

</div>

<p align="center">
  <img src="docs/demo.en.gif" alt="npm-guard: scan, baseline and the alert for a compromised update" width="800">
</p>
<p align="center"><sub>Real npm-guard 0.5.31 output. The project and its packages are real, except <code>demo-widget-logger</code>: a synthetic package that only exists in this demo and mimics an attack (none of it is executed).</sub></p>

---

## Why this exists

When you run `npm install`, you execute code written by hundreds of people you have never met. A `postinstall` script runs with your permissions, on your laptop or on a CI server where tokens and keys usually live.

Attacks on the npm supply chain are real: `event-stream` (2018), `ua-parser-js` (2021) and the 2025 campaigns that compromised very popular packages showed that malicious code almost always arrives **as an update to a dependency you already trust**.

`npm audit` does not help here: it only reports vulnerabilities that are **already catalogued**. A package that was compromised an hour ago is not on any list yet.

npm-guard looks at what a package **does**: it downloads the published code, reads it with a real parser (AST, not `grep`) and shows suspicious signals before you install.

## What it looks like

### On a pull request

When a PR changes the lockfile (`package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` or `bun.lock`), the Action analyzes **only the new or updated dependencies** and comments the result:

> ### 🛡️ npm-guard
>
> Analyzed **2** dependencies added or changed by this PR (out of 214 in the lockfile).
>
> **1 dependency needs attention:**
>
> | Risk | Package | Change | Reasons |
> |---|---|---|---|
> | 🔴 HIGH 100 | `widget@1.0.1` | updated from 1.0.0 | Version 1.0.1 started using "network", which the previous one did not<br>Version 1.0.1 started using "sensitive-path", which the previous one did not<br>Reads all of process.env or secret variables and uses the network in the same file (possible exfiltration)<br>References sensitive files (.ssh, .npmrc, .aws…) |
>
> After reviewing, approve with `npm-guard allow package@version` and commit `.npm-guard.json`.

_Illustrative example based on one of the project's automated tests._

### In the terminal

```text
$ npm-guard scan

npm-guard scan  ./package-lock.json
214 packages · 180 from cache · 12 approved · 31 metadata only (per-platform binaries)

1 package needs attention:

HIGH   100  widget@1.0.1  [updated from 1.0.0]
        • Version 1.0.1 started using "network", which the previous one did not
        • Version 1.0.1 started using "sensitive-path", which the previous one did not
        • Reads all of process.env or secret variables and uses the network in the same file (possible exfiltration)
        • References sensitive files (.ssh, .npmrc, .aws…)
        approve after reviewing: npm-guard allow widget@1.0.1
```

## Measured results

| What was measured | Result |
|---|---|
| Legitimate libraries compromised in real attacks, compared with the previous version | **201 of 206** with an alert, 180 HIGH |
| Real packages made to attack | **481 of 499** with an alert, 366 HIGH |
| False alarms: same-major updates of legitimate packages | **0 HIGH** and 2 MEDIUM out of 481 |
| False alarms: major updates of legitimate packages | 13 HIGH and 14 MEDIUM out of 452 |

The attack samples come from [Datadog's public dataset](https://github.com/DataDog/malicious-software-packages-dataset), read as text only. The legitimate ones are the 500 most downloaded npm packages plus 63 tools. How it was measured, and what the numbers do **not** prove: [Limitations](#limitations-read-before-trusting-it).

## What it does

- 🔍 **Static analysis via AST** (acorn): `child_process`, network, `eval`, reading all of `process.env`, sensitive paths (`.ssh`, `.npmrc`, `.aws`), passwords, cookies and cards saved in the browser (and the key that decrypts them: Keychain, DPAPI), crypto wallet data, persistence (cron, LaunchAgents, systemd, Run key; `.bashrc` when it shows up in a new version), clipboard reads next to a wallet address, self-spreading malware (publishes to npm and looks up the maintainer's packages or injects an install script, like Shai-Hulud), a GitHub runner registered by the package, base64 + execution, obfuscation.
- 🔀 **Version diff**: the strongest signal against supply-chain attacks is a package that **starts doing something new** in an update. npm-guard compares each version with the previous one: running processes, using the network, reading credentials or calling a domain the previous version did not call.
- 📦 **Whole project at once**: reads `package-lock.json` (v1 to v4, npm 12's), `pnpm-lock.yaml` (v5, v6, v9 and the v13 that pnpm 12 can already write, including multi-document files), `yarn.lock` (yarn 1 and yarn 2+) and `bun.lock` (Bun 1.2+), analyzes everything in parallel and shows only what deserves attention.
- ⚡ **Local cache**: the second run takes a fraction of a second.
- ✅ **Exact-version allowlist**: review once, approve. Bump the version and the alert comes back.
- 🧭 **`baseline`**: accepts the current state of the project in one go (except packages with strong signals). From then on, only **changes** raise alerts.
- 🔐 **Lockfile integrity check**: compares the lockfile hash and tarball URL (`resolved`) with the ones published in the registry. A mismatch is HIGH risk and **the allowlist cannot silence it**. On a PR, a package that starts coming from **outside the registry** (its `resolved` swapped for another URL, known as _lockfile injection_) also alerts and fails `--fail-on`.
- 🪪 **Who published it**: flags a version published **without the provenance badge** earlier versions had (a typical sign of a stolen account, as in the 2026 axios attack) or by an account that **never published** the package before.
- ☠️ **Known malware**: queries the OpenSSF malicious packages database through [OSV](https://osv.dev) with **every** dependency in the lockfile, not only the ones the PR changed. A version found to be malicious after it entered the project alerts on the next PR, and the allowlist does not silence it.
- ⏳ **Quarantine for freshly published versions**: almost all malware is removed from npm within hours or a few days. Versions up to 72 hours old add points to the other signals, and with `min-age: 3` no version younger than 3 days gets in without review.
- 🔤 **Typosquatting**: compares every new name with the **5,000 most downloaded** npm packages (`lodahs`, `crossenv`, `@type/node`). It also warns when npm has already removed the package and left only a placeholder under the name.
- 🌎 **Output in English or Portuguese**, following your system language (or `--lang`).
- 🚨 **SARIF**: alerts can go to GitHub's Security tab, pointing at the line in the lockfile.
- 🤖 **GitHub Action** that comments on the PR and can fail the job.
- 🧪 **Tested against real attacks**: the suite reproduces 7 known incidents (event-stream, ua-parser-js, coa/rc, nx s1ngularity, Shai-Hulud, chalk/debug, axios) and all of them come out HIGH. Runs on Linux, Windows and macOS, Node 18 to 26.

## Install

Requires Node.js 18 or newer.

```bash
npm install -g @lucasschiavo95/npm-guard
npm-guard --version
```

Or without installing anything: `npx @lucasschiavo95/npm-guard scan`.

If the command is not found after a global install (common on Windows with Git Bash), add npm's global folder to your `PATH`. To find it: `npm config get prefix`.

### From source

To contribute or try out changes:

```bash
git clone https://github.com/lucasschiavo95/npm-guard.git
cd npm-guard
npm install
npm run build
npm link          # creates the `npm-guard` command
```

Without `npm link`, run it directly: `node dist/cli.js check express`.

## Usage

### Whole project

Inside a project that has a `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` or `bun.lock` (if there is more than one, they are all analyzed together; or pass the path of a file or a folder: `npm-guard scan apps/web`):

```bash
npm-guard scan
```

| Option | What it does |
|---|---|
| `--all` | Show every package, including low risk |
| `--min <level>` | Minimum level shown: `low`, `medium` (default) or `high` |
| `--prod` | Ignore `devDependencies` |
| `--base <lockfile>` | Analyze only what is new or changed compared to another lockfile (or the ones in a folder) |
| `--no-osv` | Does not query OSV's known-malware database |
| `--min-age <days>` | Quarantine: a version published fewer days ago than this is **HIGH** risk (e.g. `3`) |
| `--fail-on <level>` | Exit code 1 if an **unapproved** package has risk >= `medium` or `high` (or, with `--base`, one that started coming from outside the registry); 2 if some package could not be analyzed |
| `--json` / `--markdown` | Output for other tools / PR comment |
| `--sarif <file>` | Also writes the alerts as SARIF (GitHub Security tab) |
| `-c, --concurrency <n>` | Parallel downloads (default: 6) |
| `--no-cache` | Ignore the local cache |
| `--lang <pt\|en>` | Output language (default: your system's; also `NPM_GUARD_LANG`) |

### First use: `baseline`

Established packages are compared with one of their own versions from at least 14 days earlier, so the first scan usually brings few alerts: packages with an install script, rarely downloaded or freshly created. The recommended flow is:

```bash
npm-guard scan        # 1st scan: read the list
npm-guard baseline    # accept the current state (except packages with strong signals)
git add .npm-guard.json && git commit -m "npm-guard: baseline"
```

After that, `npm-guard scan` and the GitHub Action only alert on what is **new or changed**. `baseline` does **not** accept packages with strong signals (a name close to a popular one, an install script that downloads and executes, directly or through a file it runs, an install that reads credentials and uses the network or that cannot be read, a mismatching hash, new behavior): those still need a human review.

### Approve what you already reviewed

```bash
npm-guard allow tsx@4.23.15 esbuild@0.28.2
```

Writes the exact versions to `.npm-guard.json`, next to the lockfile. **Commit this file**, so approvals apply on any machine and in CI. Run it in the lockfile's folder, or point to the lockfile with `--lockfile app/package-lock.json`.

The format is `{ "allow": { "package": ["1.2.3"] } }`. An approval covers only that exact version: a new version of the same package is analyzed again, compared with the closest approved version, and alerts on what it added.

### A single package

```bash
npm-guard check express
npm-guard check axios@1.7.0 -v      # -v shows file:line for each finding
npm-guard check some-package --diff # compare with the previous version
```

`check` looks only at the package you ask for, not at the dependencies it brings. Many attacks put the malware in a dependency: to analyze everything without installing, use `npm-guard install <package> --dry-run`.

### Installing a new dependency safely

An attack can be in a dependency of the dependency, as with axios in 2026. `install` analyzes the package **and everything it brings in**, and only then installs it:

```bash
npm-guard install some-package
npm-guard install -D typescript prettier   # as a devDependency, several at once
npm-guard install                          # no package: the whole project, instead of npm install
```

It uses the project's package manager (npm, pnpm, yarn 2+ or bun). First it updates only the lockfile, without running any package code. After the analysis:

- **low risk:** installs;
- **medium risk**, a private package that cannot be compared with npm's, or a typed name almost equal to that of a far more downloaded package (`expresss`): asks first; outside a terminal, does not install;
- **high risk**, or a package from outside npm: does not install. If you reviewed it and trust it, approve it with `npm-guard allow` and run again.

When it does not install, `package.json` and the lockfile go back to what they were.

With no package, it suits a project you just cloned: it analyzes every dependency before installing. The code **of the project itself** is not analyzed, but the scripts it runs on install are shown. And if its configuration makes the package manager run code before the analysis (`.pnpmfile.cjs`, yarn's `yarnPath` or plugins, bun's `scanner`), npm-guard shows what it is and asks whether you trust the project before calling anything. A yarn stored in the repository that is identical to the one published on npm does not count. Outside a terminal, without `--yes`, it stops.

| Option | What it does |
|---|---|
| `-D`, `-E` | As in npm: `devDependency` and exact version |
| `--dry-run` | Only analyzes, without installing or changing the project |
| `--ignore-scripts` | Installs without running the packages' install scripts |
| `-y`, `--yes` | Accepts medium risk and the project's configuration without asking (high risk is never accepted): do not use it on a project that is not yours |
| `--min-age <days>`, `--no-osv` | As in `scan` |

Yarn 1 cannot update the lockfile without installing: there, `install` stops without doing anything; use `check`.

## GitHub Action

Create `.github/workflows/npm-guard.yml` in your project:

```yaml
name: npm-guard

on:
  pull_request:
    paths:
      - package-lock.json
      - npm-shrinkwrap.json
      - pnpm-lock.yaml
      - yarn.lock
      - bun.lock
      - .npmrc
      - .yarnrc.yml
      - .yarn/**
      - .npm-extension.*
      - .claude/**
      - .vscode/**
      - .cursor/**
      - pnpm-workspace.yaml
      - package.json

permissions:
  contents: read
  pull-requests: write # to comment on the PR

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: lucasschiavo95/npm-guard@v0.5.49
        with:
          fail-on: high # or "medium"; "none" only comments
```

| Input | Default | What it does |
|---|---|---|
| `lockfile` | all of them at the root | Path to `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` or `bun.lock`, relative to the repository root |
| `fail-on` | `none` | Fails the job if an unapproved dependency has risk >= `medium` or `high` |
| `min-level` | `medium` | Minimum level shown in the report (`low`, `medium` or `high`) |
| `osv` | `true` | Queries OSV's known-malware database (sends the name and version of npm registry dependencies; mirror ones are not sent) |
| `min-age` | — | Quarantine in days: a version published more recently than this fails as **HIGH** until it is approved or gets older (recommended: `3`) |
| `comment` | `true` | Comments on the PR (the job summary is always generated) |
| `node-version` | `24` | Node version used to run npm-guard |
| `lang` | the runner's (English) | Report and comment language: `en` or `pt` |
| `sarif` | — | Writes the alerts as SARIF to this file (see below) |

The same comment is **updated** on every push instead of opening a new one.

The comment also **warns, without failing the job,** when the PR changes what the install downloads or runs outside the lockfile: `.npmrc`, `.yarnrc.yml`, the yarn stored in `.yarn/releases/`, plugins, `.pnpmfile`, `.npm-extension` (npm 12), the settings in `pnpm-workspace.yaml`, allowed install scripts (`allowScripts`, `trustedDependencies`, `onlyBuiltDependencies`), dependency patches (`patchedDependencies`) and `.npm-guard.json` itself. It also warns when the PR changes a command that **runs by itself when the project is opened** in the editor or the AI assistant (`.vscode/tasks.json` with `folderOpen`, the `hooks` of Claude Code, Cursor, Gemini CLI and Codex): the 2026 worms spread through these files, without touching any dependency.

**Quarantine with Dependabot or Renovate**: they open the PR on the same day the version comes out, so with `min-age` every one of their PRs fails, and the job does not run again by itself once the version ages. Give them the same wait, so the PR arrives already out of quarantine:

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: npm
    directory: /
    schedule:
      interval: weekly
    cooldown:
      default-days: 3
```

On Renovate, `"minimumReleaseAge": "3 days"` in `renovate.json`. That way `min-age` only holds back what arrives some other way, such as a hand-made PR. An urgent security fix waits too: approve the version with `npm-guard allow` or exempt the package from the wait (`cooldown.exclude` on Dependabot, `packageRules` on Renovate).

**Fork PRs**: GitHub gives the workflow a read-only token on PRs that come from a fork, so the Action cannot comment on the PR. The scan still runs: the report goes to the **job summary** (the PR's Checks tab) and `fail-on` still fails the job. Dependabot PRs get the workflow's permissions and comment normally.

**Cache**: scan results are cached per lockfile (`actions/cache`), saved even when the job fails: the next push to the same PR reuses what was already analyzed. On a PR with 1,295 new dependencies, 110 s the first time and 4 s on the next push.

**Monorepo with several lockfiles**: one job per lockfile, with a `matrix`. Each lockfile gets its own PR comment (with the path in the title), and one does not overwrite another:

```yaml
    strategy:
      fail-fast: false
      matrix:
        lockfile: [apps/web/pnpm-lock.yaml, apps/api/yarn.lock]
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: lucasschiavo95/npm-guard@v0.5.49
        with:
          lockfile: ${{ matrix.lockfile }}
          fail-on: high
```

With `sarif`, set `category: ${{ matrix.lockfile }}` on `upload-sarif`, so one lockfile's uploads do not replace another's. In the `paths` of `on: pull_request`, include the lockfiles in subfolders (for example `apps/*/pnpm-lock.yaml`).

### Alerts in the Security tab (SARIF)

With `sarif`, alerts also go to the repository's **Security → Code scanning** tab, pointing at the dependency's line in the lockfile, next to CodeQL's alerts:

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write # to upload the SARIF

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: lucasschiavo95/npm-guard@v0.5.49
        with:
          sarif: npm-guard.sarif
      - uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6
        if: always()
        with:
          sarif_file: npm-guard.sarif
```

From the terminal, the same file comes out of `npm-guard scan --sarif npm-guard.sarif`.

## How it works

```text
lockfile          ──► only what changed ──► download tarball ──► read the code (AST) ──► score ──► report
 (or one package)       (--base / cache)      (in memory)         + metadata + diff
```

Each signal adds points, capped at 100. **LOW** is up to 24, **MEDIUM** is 25 to 49 and **HIGH** is 50 or more. **[docs/ALERTS.md](docs/ALERTS.md)** explains each signal, with an example, when it is usually legitimate and what to do.

| Signal | Points |
|---|---|
| Version listed as **known malware** in OSV (`MAL-…` advisories) | 100 |
| Tarball or lockfile hash, or the tarball URL in the lockfile, differs from the registry | 50 |
| Opens a reverse shell: wires a terminal on the machine to a network connection | 50 |
| Publishes to npm **and** looks up the maintainer's packages or injects an install script, in the same file (self-spreading malware, like Shai-Hulud) | 50 |
| New version started using network, `child_process`, sensitive paths, browser passwords, wallet data, persistence, `.bashrc`/`.zshrc`, editor triggers, `npm publish` or obfuscated code | 30 each |
| Registers the machine as a GitHub Actions runner or creates a workflow with `toJSON(secrets)` | 40 |
| References a data collection service (oastify, Burp Collaborator, interactsh, webhook.site, pipedream, Discord webhook, Telegram bot), in the code or in the install script | 40 |
| Code hidden after 150+ spaces on the same line (off screen in the editor and in the diff) | 40 |
| Run of 16+ invisible characters, hiding code inside text that looks empty (GlassWorm) | 40 |
| Disguised address: backwards, in rot13, base64… | 40 |
| Installs a dependency from a website, outside npm (`"x": "http://…"`) | 40 |
| Stores a base64-encoded program in a field of `package.json` | 40 |
| Decodes content, writes it to a file and runs that file | 40 |
| Decompresses a program embedded in the file and runs it | 40 |
| Starts a hidden background process (no window, no output) | 25 |
| Decrypts content with a key written in the code itself and saves it to disk | 40 |
| Executable program named like a data file (`calc.dat`, `logo.png`) | 40 |
| A new version added an install script (the previous one had none) | 30 |
| Reads the clipboard **and** has a hardcoded wallet address, in the same file | 35 |
| Passwords, cookies or cards saved in the browser (`Login Data`, `logins.json`, `key4.db`…) or the key that decrypts them (Keychain, DPAPI, Linux keyring) | 30 |
| Reference to cryptocurrency wallet data (browser extensions, Exodus, Electrum, Ethereum keystore…) | 30 |
| Version published fewer days ago than the quarantine (`--min-age`) | 50 |
| Version published **without the provenance badge** the previous one in the same line (or, for the first of a new major, the previous one) had | 30 |
| Name close to a popular package | 30 |
| Reads the user name **and** the machine name, in the same file that uses the network | 25 |
| npm removed the original package, almost always for malware, and left an empty placeholder under the name (`0.0.1-security`) | 25 |
| Install script (`preinstall`/`install`/`postinstall`) | 25 |
| Reference to sensitive files (`.ssh`, `.npmrc`, `.aws`, the Claude Code, Codex and GitHub CLI logins…) | 25 |
| Persistence: cron, `schtasks`, LaunchAgents, systemd, Windows Run key (`.bashrc`/`.zshrc` only count when they show up in a new version) | 25 |
| Wallet addresses for more than one cryptocurrency in the same file | 25 |
| Uses a tool that searches the disk for secrets (TruffleHog, Gitleaks) **and** the network, in the same file | 25 |
| Hands `require` to the global scope under another name (`global['r'] = require`) | 40 |
| Installs another package while running, showing nothing on screen | 30 |
| Plants a trigger in VS Code, Claude Code, Cursor, Gemini CLI or Codex, which runs by itself when the project is opened | 30 |
| Loads another package with its name or the `require` disguised | 30 |
| Obfuscated code (`_0x…`, obfuscator.io, js-confuser) | 25 |
| Runs text as code and hands it `require` | 25 |
| That git dependency is optional: if it fails, the install says nothing (adds to the 15 for git) | 25 |
| Reads all of `process.env` or secret-like variables **and** uses the network, in the same file | 25 |
| The install script runs a file that downloads, decodes or runs commands | 30 |
| Installs an executable (`bin`) named after a system command (`node`, `npm`, `git`…), which runs instead of the real one | 30 |
| The install script runs an unreadable file (binary, encrypted, too large or nested too deeply) | 25 |
| JS file too large for full analysis (over 5 MB; up to 50 MB, checked as text), new or changed | 20 |
| Runs system commands: `child_process`, `process.execve`, `node:ffi`, `Bun.spawn`… | 20 |
| Install script that downloads or runs commands or packages (`curl`, `wget`, `sh`, `npx`, `git clone`, `python -c`…), directly or through another of its scripts (`npm run x`) | 20 |
| Install script that is a program written inline (`node -e`) and runs commands | 20 |
| Decodes content (base64, cipher or list of numbers) **and** executes, in the same file | 20 |
| Deletes the file it decoded and ran | 20 |
| `eval` / `new Function` / `new module.constructor` | 15 |
| Installs a dependency straight from a git repository, outside npm | 15 |
| Published by an account that never published the package before (no provenance) | 15 |
| Version published less than 72 hours ago | 20 |
| Package younger than 30 days | 15 |
| New version started using `child_process` or the network **only in the executable** (`bin`) of a package that is also a library (instead of the 30 points) | 10 |
| Install script that hides everything it would print (`> /dev/null 2>&1`) | 10 |
| Network modules | 10 |
| Compiles code at runtime (`vm`, `module._compile`) | 10 |
| Long encoded blobs (embedded data tables) | 10 |
| Decodes base64 **and** uses `child_process`, in the same file | 10 |
| File nested too deeply for AST analysis (checked as text only) | 10 |
| Fewer than 500 weekly downloads / no declared repository | 10 each |
| Version marked as _deprecated_ | 5 |

**When there is a previous version to compare against** (`--base`, `--diff` or the automatic diff of `scan`), only **new** behavior scores. Measured with `--diff`: a routine update of `vite`, `prisma` or `webpack` scores **0**, while a package that starts reading `~/.ssh` scores **HIGH**.

**A new dependency on an established package** (more than 100 thousand weekly downloads and over a year old when the version came out) is compared with a version of the same package published **at least 14 days earlier**, preferably from the same major. So adding `vite` or `next` to a project no longer scores HIGH for what those tools have always done, but a compromised version, with a new install script or code that started stealing tokens, still does. The 14 days ensure a malicious version never serves as the reference for another one from the same batch (nx published several within hours), and the PR comment shows which version it compared with. Freshly created packages, rarely downloaded ones and those whose lockfile source changed are still analyzed in full. If npm's download API does not respond, the list of the 5,000 most downloaded packages shipped with npm-guard is used, and the report says how many packages were left without that number.

In that case, if the version has been **live for more than 30 days**, behaviors that legitimate tools also start having (network, `child_process`, `eval`, reading `.npmrc`) count **half**: of the 1,416 compromised versions in Datadog's dataset with a known date, 1,412 were discovered within a day, and only one took more than 14. What almost only an attack does (a new install script, a new domain, hidden code, passwords, wallets) still counts in full. An **update** in a PR gets no such discount.

No single signal proves anything: the goal is to combine several and **point out where it is worth looking**. References to `.env` are deliberately not flagged, because `dotenv`, `vite` and `next` use them legitimately.

## npm-guard's own security

A security tool has to be more trustworthy than what it analyzes:

- **It never executes the code it analyzes.** It only reads it. The tarball is unpacked in memory, nothing is extracted to disk (no _path traversal_ risk) and there is a size limit against _zip bombs_.
- **Only 3 runtime dependencies**: `commander`, `acorn` and `acorn-walk`. The `.tar` reader is its own, to avoid one more library.
- **Injection-proof PR comments.** A PR's lockfile can be written by anyone; links, images, mentions (`@user`), references (`#123`) and HTML coming from it are neutralized before they reach the comment.
- **Actions pinned by commit SHA**, not by tag.
- **`pull_request` trigger**, never `pull_request_target`, which would run with write permission over third-party code.
- The Action **never installs** the PR's dependencies: it only reads the lockfile and downloads the tarballs for analysis.
- **A PR can approve itself** by editing `.npm-guard.json`. The Action warns in the comment when that happens, but the way to prevent it is to require review from whoever owns security: a `CODEOWNERS` file with `.npm-guard.json @your-team` and the branch rule "Require review from Code Owners".

### Why npm-guard flags itself

If you install it in your project, `scan` will point at npm-guard itself, sometimes as **HIGH**. This is expected: it goes through the same rules as every other package, with no exception.

| Reason | Points | Until when |
|---|---|---|
| Runs commands: `npm-guard install` calls npm | 20 | always |
| Uses the network: it queries the registry and the known-malware database (OSV) | 10 | always |
| Version published less than 72 hours ago | 20 | 3 days after each version |
| Package created less than 30 days ago | 15 | only in the project's first month |
| Fewer than 500 downloads per week | 10 | until it is more widely used |

A security tool that excuses itself would let a compromised version of itself through. Check the [code](https://github.com/lucasschiavo95/npm-guard) and approve the version you installed with `npm-guard allow @lucasschiavo95/npm-guard@<version>`. If you only use it through `npx` or the GitHub Action you will not see this alert, because npm-guard does not enter the lockfile.

## npm-guard and the alternatives

- **`npm audit`** covers already-known vulnerabilities. npm-guard covers **suspicious behavior**, which is what shows up before anything is catalogued. Use both.
- **Waiting out new versions** (`minimumReleaseAge` in pnpm and Renovate, `cooldown` in Dependabot) holds back **every** recent version without looking at its content, and works well because almost all malware is removed within days. npm-guard looks at **what the version does**, and also alerts on what got past the wait or was let in urgently. They complement each other, and `min-age` applies the same wait with any package manager.
- **Provenance** shows where a version was published from, not whether the code is safe. npm-guard alerts when it disappears and keeps analyzing when it is there.
- **Services like Socket and Snyk** offer similar analysis as a product, with dedicated databases and teams, and are far more mature than this project. npm-guard is a **local, open and easy-to-audit** alternative, with no account and no server of its own. It only talks to npm (package names and versions) and to OSV (name and version of npm registry dependencies; `--no-osv` turns it off).

## Tests

```bash
npm test          # builds and runs the tests
npm run coverage  # the same, measuring coverage (Node 22.8+); CI requires 90% of lines
```

It uses Node's built-in test runner, with **no extra dependencies**, and runs **offline**: an in-memory fake registry serves the test packages. There are over 600 tests, covering:

- **Real attacks**: 9 reproductions of 7 known incidents (Shai-Hulud in three variants), run through the same flow as a PR (lockfile before and after the attack). All of them come out **HIGH**:

  | Incident | What gives it away |
  |---|---|
  | event-stream / flatmap-stream (2018) | new, freshly created dependency that builds an in-memory module to run code |
  | ua-parser-js (2021) | new `preinstall` + started using `child_process` |
  | coa / rc (2021) | new `preinstall` + obfuscated code |
  | nx "s1ngularity" (2025) | new `postinstall` + reads `~/.ssh`/`.npmrc` + sends `process.env` over the network |
  | Shai-Hulud (2025) | `postinstall` runs a file too large to analyze |
  | Shai-Hulud, the spreading part (2025) | publishes to npm and looks up the maintainer's packages + TruffleHog + workflow with `toJSON(secrets)` |
  | Shai-Hulud 2.0 (2025) | new `preinstall` + registers the machine as a GitHub runner + no longer has the earlier provenance |
  | chalk / debug (2025) | new version gained obfuscated code |
  | axios / plain-crypto-js (2026) | axios without the provenance earlier versions had + new dependency with an obfuscated dropper |

- **Analyzer**: fixtures with attack patterns described in public incident reports (reading `~/.npmrc` and `~/.ssh`, `process.env` sent in a request, base64 + `eval`, obfuscation, `curl | sh`) and benign fixtures, to make sure they raise no alarm.
- **Tarballs built to deceive**: the tar reader follows the rules of the tar npm uses to install (file types, zero blocks, base-256 sizes, PAX headers, bad checksums); code in a file without a `.js` extension loaded through `main`, `bin`, `exports` or `require` is analyzed.
- **Disguised names**: `require` with the module name in a constant, in pieces (`join`, `reverse`, `concat`, `replace`), in base64, hex or character codes, through `Module._load` or a renamed `createRequire`; `fetch` and `process` under another name; paths like `~/.npmrc` built bit by bit; code in invisible characters.
- **A lockfile that lies**: a dependency marked by hand as bundled (`inBundle`) or as a per-platform binary (`os`/`cpu`), which npm installs all the same, is analyzed. So are a second copy of the same version with another tarball, an `integrity` with two hashes, an `npm-shrinkwrap.json` (which npm uses instead of `package-lock.json`) and a clean lockfile from another package manager added as a decoy.
- **Hidden install scripts**: a script that only exists in the `package.json` inside the tarball, a `binding.gyp` that runs commands (npm runs `node-gyp` on its own) and scripts of bundled dependencies (`bundleDependencies`).
- **Unreadable files**: code hidden after thousands of nested parentheses (which overflows the parser's stack) or written in syntax the parser does not read (Flow, JSX) is still analyzed, as text.
- **Data theft and self-spreading malware**: browser passwords, crypto wallets, clipboard address swaps, persistence, npm publishing and GitHub runners, each rule with cases that must alert and legitimate cases measured in real projects (axios, @sentry/node, dotenvx, nx, webpack, @octokit, puppeteer, playwright).
- **Scoring, typosquatting, tarball and lockfile** (`package-lock.json` v1 to v4, `pnpm-lock.yaml`, classic and Berry `yarn.lock`, `bun.lock`).
- **End-to-end `scan`**: version diff, `--base`, allowlist, tampered lockfile, cache and one failing package not taking down the rest.
- **Odd inputs**: a hand-edited allowlist, packages named `constructor` or `toString`, a binary `bun.lockb`, a registry that never answers, a PR with hundreds of alerts and the script that comments on the PR.
- **Precision and `baseline`**: prose and URLs are not "sensitive files", an update that keeps the same behavior does not alert, one that starts reading `~/.ssh` alerts HIGH, and `baseline` accepts build tools but not packages with strong signals.
- **PR comment safety**: nothing from the lockfile becomes a link, image, mention or HTML.
- **Docs and dependencies**: every signal must be explained in [docs/ALERTS.md](docs/ALERTS.md) with the right points, and no dependency may require a newer Node than npm-guard promises.

CI runs everything on Linux, Windows and macOS, with Node 18 to 26, including a real scan and the GitHub Action itself. A separate workflow measures false alarms on 563 real legitimate packages, at pinned versions, and fails if any goes up a level (see [Limitations](#limitations-read-before-trusting-it)). After every publish, and once a week, another workflow installs the package from npm on all three systems and four Node versions and tests every command.

> The fixtures are **synthetic and inert**: they are never executed, only read by the parser, and use `.invalid` hosts. There is no real malware in the repository. The incidents above are reproductions of the patterns described in public reports, not the original packages (npm has removed them).

## Limitations (read before trusting it)

npm-guard is a **heuristic**: a high score calls for manual review; a low score **does not prove** the package is safe.

- **False positives on the first scan.** With no previous version in the lockfile, an established package is compared with one of its versions from at least 14 days earlier (see [How it works](#how-it-works)); the others are analyzed in full, and rarely downloaded or freshly created build tools show up as risky. Run `npm-guard baseline` after reviewing: from then on only what **changes** alerts again.
- **False alarms measured on legitimate packages.** A workflow analyzes 563 pinned versions (the 500 most downloaded npm packages plus 63 large, native or command-line tools) in the three PR scenarios, and fails if any case goes up a level (`scripts/benignos.mjs`, baseline in `bench/benignos.json`):
  - **update within the major**, the typical Dependabot PR: **no HIGH** and 2 MEDIUM out of 481;
  - **major update**: 13 HIGH (2.9%) and 14 MEDIUM out of 452, almost always a new install script, or network and sensitive-file reads the new version started having (pnpm 11 → 12, vite 7 → 8, @sentry/cli 3 → 4);
  - **new dependency**: 2 HIGH (0.4%) and 5 MEDIUM out of 563. Before the comparison with an established version it was 32 HIGH (5.7%), almost all build tools, deploy CLIs and observability SDKs (vite, next, prisma, wrangler, dd-trace). The 2 left are a package with no reference version (`@sentry/cli`) and a rarely downloaded one (`@apminsight/native-stats`, whose install script runs `npx`).
- **For a new dependency on an established package, what it already did does not count.** Only what changed since a version from at least 14 days earlier scores. A popular package that was always malicious, or an attack that goes undiscovered for more than 14 days, would not alert this way. On the 219 compromised libraries in Datadog's dataset, treating **all** of them as established (the worst case), HIGH went from 207 to 212 and 3 lost their alert, because it came only from network use the package always had, not from the malicious code. With the 3-day quarantine, 217 HIGH before and after. The discount for versions live for more than 30 days was measured the same way, assuming each of them had survived 31 days: none changed level. The discovery date is the dataset's, which may under-represent attacks that take long to be noticed.
- **`baseline` accepts what is already in the lockfile.** A package that is already compromised today, with no strong signal, would be accepted. That is why it leaves out packages with strong signals, versions published less than 72 hours ago and versions that lost the provenance badge.
- **It does not tell intent apart.** It sees behavior. A compromised version of a legitimate library shows the same signals as the original; the **diff** is what helps.
- **Provenance does not prove a version is legitimate.** Losing it on a version whose predecessors had it (`provenance-lost`) points to a stolen account, but having it clears nothing: of the 219 compromised libraries in Datadog's dataset, **20, all from 2026** (TanStack, Red Hat, OpenSearch and others), were published by the project's own GitHub Actions, with provenance, because the attack took over CI and not just a token. That is why npm-guard gives no discount to versions with provenance: we measured such a discount, and it would have taken 7 of those versions out of HIGH.
- **The diff is per package, not per file.** In a new version, a behavior the package already had in some file (network, `child_process`…) does not score again when it shows up in a new file. That avoids alarms on every build-tool update, but a library that already runs processes can gain another one without an alert; signals combined in the same file (`env-exfil`, `decode-exec`) and the publishing signals still apply.
- **JavaScript only**: `.js`, `.cjs` and `.mjs` files, the files install scripts run, and the ones Node can load as JavaScript (`main`, `bin`, `exports` and `require` with a fixed string, any extension). Module names and paths built from constants and simple string operations are resolved; those that depend on something that only exists at runtime (a custom decoding function, a file that is read, the network) are not. Files over 5 MB (bundles like `plotly.js`'s) are checked as text only, up to 50 MB; above that, they are not read. Binaries and WASM are not inspected, and packages with only a binary for one platform (`@esbuild/*`: the name mentions the platform, over 1 MB, no install script and no JavaScript entry point) only get their metadata analyzed.
- **`yarn.lock` does not tell devDependencies apart**: the format does not record it, so `--prod` is ignored (with a warning). Yarn 2+ also does not store the sha512 hash, so the lockfile integrity check does not apply there.
- **Typosquatting by edit distance only**: it compares against the 5,000 most downloaded packages and ignores popular names shorter than 5 letters to avoid false positives. Imitations with a prefix or suffix (`plain-crypto-js` vs `crypto-js`, `react-dom-builtin`, `express-v4`) are not caught by this rule, but the other signals usually catch them: of the 76 malicious packages in Datadog's dataset named after a popular package plus an affix that pretends to be the same package (`-js`, `-v4`, `-latest`, `plain-`, `node-`…), 74 are HIGH counting the version's age (install script, newly created package). A rule for these names was measured and dropped: it would add 1 case and flag legitimate names such as `dedent-js` and `http-proxy-3`.
- **The worm rule sees the usual way of publishing.** `worm-publish` catches `npm publish` (and equivalents) together with a search for the maintainer's packages or a rewritten install script. Malware that publishes by calling the registry API directly (a `PUT` on the package), without the CLI, is not caught by it; the other signals (token, network, new install script) still apply.
- **The OSV lookup leaves your machine**: it sends `api.osv.dev` the name and version of npm registry dependencies (mirror ones and those with no URL in the lockfile, which may be private, are not sent). Turn it off with `--no-osv` or `osv: false`. If OSV does not answer, the analysis goes on without that layer and the report says so.
- **Patches are not analyzed.** A `patchedDependencies` entry (npm 12, pnpm and bun) or yarn's `patch:` protocol changes the package's code after the download, with a file from your repository. The report warns when a PR adds or changes one; the content of the `.patch` is for you to review.
- **Dependencies outside the npm registry** (git, URL, loose tarball) are not analyzed. On a PR (`--base`), the ones that **started** coming from outside the registry alert as high risk; the ones already in the base are only listed.
- **Registry mirrors** (Artifactory, Nexus, Verdaccio, npmmirror): the package is analyzed from npm, as long as the lockfile has the sha512 hash, and that hash must be the one published on npm (otherwise it is high risk). The same goes for a `package-lock.json` without `resolved` (npm's `omit-lockfile-registry-resolved` option). A **private** package on the mirror, not on npm, shows up in the not-analyzed list. If nothing could be analyzed, the result warns instead of saying all is well.
- **Tested against real malware, with caveats.** It ran on 721 samples from [Datadog's public dataset](https://github.com/DataDog/malicious-software-packages-dataset) (2024 to 2026), read as text only, on an isolated machine:
  - **compromised legitimate libraries**, compared with the previous version, as in a PR: **180 of 206 HIGH** and 201 (98%) with an alert. Counting the version's age on the day after discovery (`recent-release`), **200** HIGH; with the 3-day quarantine (`min-age: 3`), **204**;
  - **packages made to attack**, scored as on the day they were found: **366 of 499 HIGH** and 481 (96%) with an alert. Counting the version's age, **421** HIGH; with the 3-day quarantine, **471**. The ones that pass almost always have no code that runs on install (they only squat the name, are spam or ship only a binary) or keep the malicious code in a dependency, which the lockfile `scan` analyzes separately;
  - **on the newest samples the result is worse.** In 275 malicious packages from August to October 2026 (one per name, drawn at random), **116 HIGH** and 199 (72%) with an alert; counting the version's age, 144 and 232 (84%). In another 256 from the same period, which the project had never seen, it was worse still: **113 HIGH** and 133 (52%) with an alert, not counting age. Most of the ones that pass have no malicious code in the package itself (families with a company's name and version 100.0.0, spam with no JavaScript, only a binary), but some do: less common obfuscators and encrypted code split across several packages;
  - **with the 0.5.45 rules**, in 317 packages from April to June 2026 that the project had never seen (one per name): **248 HIGH** (238 before) and 270 (85%) with an alert, not counting the version's age. Many belong to campaigns the project already knew from other packages, so expect less on a new campaign;
  - **a backdoor added to a library that already used the network is only caught if the address is written in the call.** `xrpl` and `@solana/web3.js` started sending private keys to a new domain with a `fetch("https://…")`, and `new-endpoint` flags it (MEDIUM; HIGH counting the version's age). An address built at run time, or a domain the library already called, gets through;
  - the dataset was built mostly with GuardDog, another detection tool, so the numbers may favor tools that look for similar patterns. The 9 attack reproductions in the automated tests are rebuilt from public reports.
- **Tested in a real Action**, in a test repository on GitHub, with real PRs: a common dependency, a dependency with an install script (fails, then gets approved in `.npm-guard.json`), a Dependabot PR, a monorepo with pnpm and yarn in subfolders (one job per lockfile), a tampered lockfile (`resolved` and integrity swapped: HIGH 100, fails the job and shows up in Code scanning) and a PR with 1,295 new dependencies. The problems found there (a lockfile source swap that skipped analysis, an alert that did not show up in Code scanning, one lockfile's comment overwritten by another's, and the cache not being saved on a failing PR) were fixed.
- **Tested on real projects.** It ran on 24 projects (Next.js, Vite, Expo, T3, Outline, Strapi, shadcn/ui, n8n, SvelteKit, NestJS, Excalidraw, Jest, Elysia, Astro, React, Prettier, Docusaurus, Ghost, Hono, Express, ESLint, opencode, npm/cli and the Vite repository), over 35,000 packages across the four lockfile formats, with no errors and memory capped at 1 GB, and on 5 simulated PRs (the current lockfile compared with one from months earlier, in React, Strapi, Prettier, opencode and npm/cli). The false positives found in these tests were fixed; the wallet, worm, persistence, secret-scanning and browser-password rules flagged no legitimate package, and the data-collection and hidden-code rules fired on none of 3,000 legitimate packages.

## Roadmap

- [x] `pnpm-lock.yaml` and `yarn.lock` support
- [x] `bun.lock` support (not the binary `bun.lockb`: generate the text file with `bun install --save-text-lockfile`)
- [x] Output in English
- [x] Typosquatting list with the ~5 thousand most downloaded packages
- [x] Publish to npm
- [x] Rules for crypto wallets, clipboard and persistence

## Structure

```text
action.yml          GitHub Action (composite)
docs/ALERTS.md      what each alert means, with examples (ALERTAS.md in Portuguese)
examples/           example workflow to copy
src/
  cli.ts            commands and flags (commander)
  scan.ts           one package: metadata → tarball → analysis → score
  install.ts        what installing runs: scripts, binding.gyp, bundled dependencies
  safe-install.ts   the install command: updates only the lockfile, analyzes, then installs
  scan-lock.ts      whole lockfile: parallelism, cache, diff, allowlist, baseline
  lockfile.ts       package-lock.json, pnpm-lock.yaml, yarn.lock and bun.lock reader
  lock-format.ts    strict reader for the pnpm-lock.yaml and yarn.lock format
  registry.ts       registry.npmjs.org and api.npmjs.org
  tarball.ts        download, hash check and a minimal tar/gzip reader
  analyzer.ts       AST detection rules
  analyzer-pool.ts  splits large packages across the machine's cores (analyzer-worker.ts)
  walk.ts           walks each file's tree
  resolve.ts        what a name or string is worth: constants, pieces, encodings and aliases of require/fetch/process
  remote-deps.ts    dependencies that come from a website or git, outside npm
  native-file.ts    executable program named like a data file
  osv.ts            lookup in the known-malware database
  pr-config.ts      what the PR changes in the install outside the lockfile
  typosquat.ts      edit distance with transpositions against popular names
  popular.ts        the 5,000 most downloaded packages (generated by scripts/update-popular.mjs)
  score.ts          weights and risk level
  sarif.ts          SARIF output for GitHub's Security tab
  report.ts         terminal and Markdown (PR comment) output
  summary.ts        what each output shows and its limits, computed in one place
  i18n.ts           English and Portuguese
  cache.ts, config.ts, http.ts, pool.ts, types.ts
scripts/            test runner, popular-list updater, the Action's PR comment and the tar differential test
test/               tests (node --test) and utilities (fake registry)
```

## Contributing

Issues and pull requests are welcome. What helps most:

- **False positives**: open an issue with the package and version (especially after `baseline`, which is when an alert should mean something).
- **Attack patterns** the analyzer does not recognize, described in public reports.
- **Popular names list**: to refresh it, run `npm run build && node scripts/update-popular.mjs`.

Before opening a PR, run `npm test`. Details and project rules in [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability in npm-guard itself, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
