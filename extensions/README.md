# Extensions in this checkout

`/priority` lists and sets `auth.accountPolicies` for logged-in `openai-codex` accounts. The implementation is `extensions/priority`. `.omp/extensions/priority` links to that directory, and omp discovers it when the working directory is this repository.

Project discovery does not apply in other directories. To load `/priority` everywhere, point your own `~/.omp/agent/config.yml` at the clone. That file also holds logins and account priority, so leave it out of git:

```yaml
extensions:
  - /absolute/path/to/this/clone/extensions/priority
```

```
/priority
/priority 1 100
/priority lucas 80
/priority even
```
