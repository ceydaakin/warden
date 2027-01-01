# warden

A Mac cleaner that knows what is running.

Most cleaners know which folders are caches. warden also checks which
processes are alive, which files they hold open and which git work is
unpushed, so it never offers to delete something you are still using. It
explains every item, cleans only what you pick, and logs everything it does.

It is a command line tool and a small menu bar app. A background watcher can
tell you when something piles up again. It only notifies, it never cleans on
its own.

## Install

```sh
brew install --cask ceydaakin/tap/warden
```

This installs `Warden.app` (menu bar) and the `warden` command. Remove both,
plus the background watcher, with:

```sh
brew uninstall --cask warden          # app, command, watcher
brew uninstall --zap --cask warden    # also state, logs and backups
```

From source: `go install github.com/ceydaakin/warden/cmd/warden@latest`.

## Use

```sh
warden                  # scan, then pick what to clean
warden scan --json      # machine-readable report
warden clean --id 3f2a91c0,77b0e1d2 [--dry-run] [--yes]
warden clean --all [--dry-run] [--yes]   # everything under "Can be cleaned"
warden history          # everything warden has done
warden watch install    # background check every 15 minutes
warden watch status
```

Example:

```
warden · load 4.3 (12 cores) · swap 8.2/9.2 GB · 25.0 GB free · 1104 processes
  ! swap 8.2 of 9.2 GB used, a restart clears it

Can be cleaned
    1    31.2 GB  Claude scratchpad, session 618976761346
                  idle 14h, mostly derived265 (27.1 GB) → move to Trash
    2    10.9 GB  Go build cache
                  rebuilt automatically on the next build → delete (rebuilds itself)
    3    61.1 MB  Worktree app-sentry-fix (fix/sentry)
                  PR merged, 2 uncommitted files will be backed up first → remove worktree (branch kept)

In use (left alone)
        100.3 MB  Firebase emulator (pid 28639)
                  another process is connected to it (e.g. pid 95373)

Pick items to clean (e.g. 1,3-5 · a = all · Enter = none):
```

## What it looks at

| Kind | Offered when | What cleaning does |
|---|---|---|
| Dev servers and emulators (Firebase, Expo, Metro, Vite, Next, tsx, llama.cpp, ...) | orphaned for over an hour, or running over two days, and nobody is connected to them | `SIGTERM` |
| Docker containers named `*test*`, `*e2e*`, `*tmp*` | running over 24 hours | `docker stop` (never removed) |
| Unused Docker images & reclaimable build cache | over 100 MB reclaimable in `docker system df`, and Docker runs on this Mac | `docker image prune -a` / `docker builder prune -a` (containers and volumes stay) |
| Superseded Xcode Simulator runtimes | older than the newest installed runtime for that platform, not booted or held | `xcrun simctl runtime delete` |
| Old unused Rust nightly toolchains | dated `nightly-YYYY-MM-DD-*`, superseded by a newer nightly, not default/active/overridden | `rustup toolchain uninstall` |
| Claude Code temp folders (`/private/tmp/claude-<uid>`) | idle 12 hours and no process holds a file in them; idle Xcode build folders are offered on their own when only the rest of the session is in use | moved to the Trash |
| Git worktrees in `~/GitHub`, `~/Developer`, `~/src`, `~/code`, `~/projects` (or `$WARDEN_ROOTS`), including one extra folder down and leftovers `git worktree list` knows about (`/tmp`, `~/.codex/worktrees`, …) | every commit is on the remote, idle 3 days, and the PR is merged, closed or stale | uncommitted changes backed up, then `git worktree remove` (the branch stays) |
| Inactive project dependencies (`node_modules`, `Pods`, `.venv`/`venv`, `.next`, `target`, Gradle `build`) inside git repos under project roots | repo idle 7 days and nothing running in it, over 100 MB, the file that rebuilds it is there, no git-tracked files or git checkouts inside | deleted (rebuilt by the package/build manager) |
| Developer & temp caches (npm, npx, Gradle, Xcode DerivedData, iOS DeviceSupport, CocoaPods, Homebrew, pip, Yarn, Go build/module/temp caches, Bun, pnpm, conda pkgs, uv, Maven, pub, Playwright, Hugging Face, Firebase emulators, Bazel, clang modules, Cursor sandbox/caches, VS Code VSIXs, Chrome cache, dotslash, Claude Desktop cache, Node, MongoDB binaries, Electron, node-gyp) | over 100 MB freeable and not in use | deleted (each tool rebuilds it) |

It also reports load, swap and free disk, and warns when they are out of line.

## Safety

- **Nothing in use.** Before each action warden takes a fresh `lsof` and
  refuses any folder a process holds. If `lsof` fails or is cut short, nothing
  is cleaned. Project dependencies need the whole repo to be free. Idle times
  are checked again too.
- **Allowlists, not denylists.** Deletes only hit the listed cache folders,
  verified temp caches (Bazel, Cursor sandbox, clang modules, stale `go-build*`), and
  marker-verified untracked dependency directories inside git repos under your
  project roots; Trash only works inside the Claude temp folder; worktree
  removal only for linked worktrees whose main repo is inside a project root.
  Tool-managed cleanups (Docker images/build cache, superseded Simulator
  runtimes, old Rust nightlies) re-verify their allowlist right before acting.
  Symlinked targets are refused. Folder walks skip `.git` and cap how many files
  they stat, so a scan cannot pin the Mac.
- **Same process, or nothing.** A process is stopped only if its pid still has
  the same owner and command line as when you picked it.
- **Unpushed work stays.** Worktrees with commits that are not on the remote
  are never offered, and that is checked again just before removal.
- **Everything is logged** to `~/Library/Logs/warden/operations.jsonl`
  (`warden history`). Worktree backups go to
  `~/Library/Application Support/warden/backups/`.
- **Shared caches stay.** A conda `pkgs` folder that an environment softlinks
  into, or a uv cache in `link-mode = symlink` (`UV_LINK_MODE` or `uv.toml`),
  is shown as kept: deleting it would break those environments.
- **Sizes are what a delete frees.** A hard-linked file counts only when all
  its links are inside the folder.

Open:
- If `simctl`, `rustup` or the Docker endpoint cannot be read, those items are
  left out of the scan without a note.
- Files cloned only within one folder count as shared, so that folder can show
  less than a delete frees.
- A project's own `pyproject.toml` can set uv's `link-mode`; only the
  environment variable and the user and system `uv.toml` are checked.
- `UV_LINK_MODE` is read from warden's own environment. The menu bar app and
  the watcher do not see variables set in your shell profile, so set
  `link-mode` in `uv.toml` for those to keep a symlinked uv cache.
- Worktree backups cover untracked files but not ignored ones (`.env`,
  files in `.git/info/exclude`), which `git worktree remove` deletes.

## The background watcher

`warden watch install` adds a LaunchAgent that runs every 15 minutes with
`ProcessType=Background`, low-priority I/O and `nice 10`, so macOS throttles it.
A normal check is `ps`, `sysctl` and `docker ps`: about 0.3 s and 0.15 s of CPU,
then the process exits. The folder scan runs at most once a day (hourly while
the disk is below 15% free). You get a notification only when the set of
problems changes, and it tells you when the same thing keeps coming back
("Firebase emulator left running again (3 times)").

## Compared with Mole

[Mole](https://github.com/tw93/Mole) is a broad, excellent cleaner: app
uninstalls, system caches, a disk explorer. warden is narrower and aimed at
developer machines: it checks running processes, open files, containers and
git state before it offers anything. They work well side by side.

## Build

```sh
make test     # go vet + tests
make app      # dist/Warden.app with the CLI inside (universal)
```

Releases: push a `v*` tag; CI runs `scripts/release.sh`, which publishes the
zip and updates the cask in `ceydaakin/homebrew-tap`.

The app is ad-hoc signed, not notarized. The cask clears the download
quarantine so it opens normally.

## License

MIT
