# WarpSocks

- Never mutate git from WSL.
- Build and test on Linux via:
  `linux-task.ps1 -Mode build -Project D:\Forgejo\warpsocks -Command 'make -j"$(nproc)" check-headers check-arch test-foundation test-netsetup test-hev test-app'`