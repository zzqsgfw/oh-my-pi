# Extensions in this checkout

Implementations live under `.omp/extensions/<name>/`; OMP discovers this
directory when it is launched from the repository root. No implementation or
symlink lives in a top-level `extensions/` directory.

Installed in this checkout:

- `priority` — `/priority` account policy editor
- `task-mix` — task subagent model rotation
- `remote-models` — Remote Models client extension (`/remote-models`)

For user-wide use without a config `extensions:` entry, the default profile
has symlinks under `~/.omp/agent/extensions/` pointing at these directories.
Project discovery and global discovery resolve to the same real paths, so OMP
loads each extension once.
