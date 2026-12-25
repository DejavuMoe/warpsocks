# WarpSocks

- Never mutate git from WSL.
- Never add AI/agent attribution to git commits, tags, or PRs (no `Co-Authored-By`, `Generated-By`, or AI footers; enforced by `.githooks/commit-msg`). Keep only normal human or non-agent contributors (e.g., `dependabot[bot]`).
- Keep `core.hooksPath` set to `.githooks` and never bypass git hooks with `--no-verify`.
- Build and test on Linux via:
  `linux-task.ps1 -Mode build -Project D:\Forgejo\warpsocks -Command 'make -j"$(nproc)" check-headers check-arch test-foundation test-netsetup test-hev test-app'`
