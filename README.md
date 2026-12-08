<p align="center"><img src="demo/smallcornerlabs-wordmark.png" alt="SmallCornerLabs" width="360"></p>

# Server Cloner — Free Linux VPS Migration Tool

**English** · [Tiếng Việt](README.vi.md)

[![Latest release](https://img.shields.io/github/v/release/smallcornerlabs/ServerCloner)](https://github.com/smallcornerlabs/ServerCloner/releases/latest) [![MIT License](https://img.shields.io/badge/License-MIT-blue)](LICENSE) [![Unit tests](https://github.com/smallcornerlabs/ServerCloner/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/smallcornerlabs/ServerCloner/actions/workflows/ci.yml)

Migrate Linux applications and data between VPS or cloud servers you administer. Server Cloner is free, runs on your computer, and guides you through SSH checks, a two-pass transfer, and cutover.

**[Download ZIP](https://github.com/smallcornerlabs/ServerCloner/releases/latest/download/server-cloner-local.zip)** · **[Quick start](#quick-start)** · **[Watch video](#linux-vps-migration-demo)** · **[Try demo](#try-demo)** · **[Benchmark](#ssh-and-preflight-benchmark)**

**Official website** · <https://smallcornerlabs.com/server-cloner>

## What’s new in v1.3.0

- Upgrade mode transfers additional cron, logrotate, Supervisor, fail2ban and UFW configuration. Preflight flags items that need manual review, including UFW rules that could block SSH after reboot.
- Reopen the app after a disconnect and attach to an rsync job still running on the destination. Attach streams its status and logs. Re-run Clone or Cutover when the transfer finishes to complete the subsequent steps.
- Check public IPv4 DNS and HTTPS after changing DNS. With a CDN proxy, a successful HTTPS response can show the site is reachable. Use a separate origin check to confirm the new server behind the proxy.

See the [full release notes](https://github.com/smallcornerlabs/ServerCloner/releases/tag/v1.3.0).

## Linux VPS migration demo

Watch the 1-minute English walkthrough to see how Server Cloner checks both servers over SSH, lets you choose which files and data to move, and helps verify the new server before you switch DNS.

https://github.com/user-attachments/assets/6d114399-3f32-41c0-b8c1-e6f31f19291e

## Quick start

1. Install [Node.js 24 LTS or newer](https://nodejs.org/en/download/). Use the official installer on Windows or macOS, or run `nvm install 24` on Linux after setting up [nvm](https://github.com/nvm-sh/nvm#installing-and-updating).
2. [Download and extract the ZIP](https://github.com/smallcornerlabs/ServerCloner/releases/latest/download/server-cloner-local.zip), then open a terminal in the extracted folder and run:

   ```bash
   npm ci
   npm start
   ```

3. Open <http://127.0.0.1:3000/>. English is the default. Choose **VI** in the dashboard to switch to Vietnamese.

Prefer Git? Clone [the repository](https://github.com/smallcornerlabs/ServerCloner) and run the same commands from its root.

## Try demo

Open <http://127.0.0.1:3000/?demo=1> after starting the app. Demo mode uses sample data, so you can inspect the workflow before connecting any servers.

![English Server Cloner demo showing server setup, connection checks, folder selection, transfer and cutover](demo/server-cloner-en.gif)

## How Linux VPS migration works

| Migration mode | When to use it | What happens |
| --- | --- | --- |
| **Same Linux release** | Both servers run the same distribution and release, such as Ubuntu 22.04 → 22.04. | Copies the Linux filesystem with rsync. Review the selected paths, mounted volumes, and SSH access that may be copied to the destination. |
| **Upgrade within a distribution** | Moving to a supported newer release of the same distribution, such as Ubuntu 22.04 → 24.04. | Reinstalls supported packages through apt, copies selected data and configuration, and uses dump and restore where supported. |

The upgrade workflow targets Ubuntu and Debian. Review preflight results for your OS, services, mounts, and databases before proceeding. Changing distributions or downgrading is outside the supported workflow.

## SSH and Preflight benchmark

We tested v1.2.0 on December 7, 2026 between a live Ubuntu 22.04 source VPS and an Ubuntu 24.04 destination on MONA Cloud. The dashboard ran locally on a Mac with Node.js 24.

![Local Server Cloner checks SSH to both VPS hosts while a synthetic data stream travels directly from source to destination](demo/ssh-preflight-benchmark.png)

| Measurement | Observed result |
| --- | --- |
| Destination-to-source SSH setup and remote command | 757–778 ms across two successful trials |
| Synthetic SSH stream | 17.8–17.9 MiB/s, with up to 64 MiB per probe |
| Connection checks | Two passed. One failed before the source SSH handshake. |
| Upgrade Preflight | 52.6 s. OS compatibility and disk-space checks passed. |

The benchmark covers SSH and Preflight. The stream uses synthetic data, and migration time depends on the actual files, packages, databases and service checks. See the [full benchmark methodology and results](https://smallcornerlabs.com/blog/server-cloner-ssh-preflight-benchmark) and [individual measurements](benchmarks/ssh-preflight-2026-12-07.json).

## Move an old VPS to a new VPS

1. **Prepare both servers.** Back up the source and test that you can restore it. Use a destination you can overwrite. Have SSH access with root or passwordless sudo on both servers, and check that the destination can open an SSH connection to the source.
2. **Run connection checks and preflight.** Get the expected SSH host fingerprints from a trusted channel and compare them with the values shown in the dashboard. Initial connection checks and preflight can authenticate before confirmation, so enter credentials only for hosts you already trust.
3. **Choose what to transfer and run Clone.** Review Docker volumes, database directories, and additional mounts. The first pass copies data while the source remains active.
4. **Run Cutover in a maintenance window.** The final pass can stop services and reboot the destination. Before changing DNS, verify SSH access, HTTPS, application health, database reads and background jobs on the destination.
5. **Change DNS once the destination passes.** Keep the source available while you validate traffic. Review which system accepted writes before rolling back DNS. The app's rollback action restarts source services; assess any data written on the destination separately.

Use the [Linux VPS migration checklist](https://smallcornerlabs.com/blog/vps-to-vps-migration-checklist) to plan backups, verification and DNS cutover.

## How Server Cloner handles SSH credentials

- The dashboard binds to `127.0.0.1`. The app uses SSH credentials from the form in the local process to authenticate to the source and destination. The local app has no SmallCornerLabs account or hosted migration backend.
- The destination pulls data directly from the source over SSH. The app creates temporary SSH access for the transfer and attempts to remove it during cleanup. After an interruption, review both machines for leftover access.
- Job logs stay on your computer in `~/.server-cloner/logs/` by default. Review and redact logs before sharing them. The filesystem copy itself can include user accounts, SSH access files and application secrets, depending on what you select.

## Frequently asked questions

**Can I migrate Docker workloads?** Check where Compose stores persistent data and whether it uses bind mounts or named volumes. Then verify the restored containers, their data and health on the destination.

**Can I keep the same IP address?** The tool copies server workloads. IP reassignment depends on your providers. If the IP changes, update the relevant DNS records after testing the new server.

**Can I migrate with zero downtime?** The first pass reduces the work left for cutover. Plan for a maintenance window when services stop or the final state is synchronized.

## Contributing

Run `npm test` for unit tests and `npm run test:integration` for container-based integration tests with local Docker. For issues, include the Server Cloner version, source and target OS versions, and sanitized output. Share credentials and private keys with nobody.

See the [SmallCornerLabs local setup guide](https://smallcornerlabs.com/blog/run-server-cloner-locally) for a walkthrough. Source code is available under the [MIT License](LICENSE).

Report security concerns privately using the [security policy](SECURITY.md).
