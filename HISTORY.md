# Change history

## 2026.12.007

- A host name from the hosts file is checked before it is used: only letters, digits, `.`, `-` and `_` (not starting with `-`) pass, anything else is skipped. Before, a name such as `-f` became an option of `ping`. `ping` also gets `--` before the host.

## 2026.12.006

- **Fixed: the ping result was thrown away whenever SSH worked.** The SSH part overwrote `availability.log` with an empty string, so only hosts that could not be reached over SSH were ever written there and a recovered host never got `STATUS: UP` (on a live instance the file listed 8 hosts and no `STATUS: UP` at all).
- **No device names in the code:** the hard-coded host exclusions are gone; `exclude` in `/etc/sentinel/overhealth.conf` or `-x REGEX` (the code now collects everything it is not told to skip).
- **SSH offers only its own key** (`IdentitiesOnly`, `IdentityAgent=none`): no more "Too many authentication failures" and failed logins caused by keys from an ssh-agent.
- **Exit code:** `1` when no host could be collected, `2` when the run cannot start (missing key, no hosts); it was always `0`, so systemd showed a broken collection as a success.
- **Home Assistant removed** (it read a long-lived token from Sentinel's configuration, which Sentinel no longer allows); `homeassistant.log` is not written any more.
- A comment after an address in the hosts file no longer matters; settings file, `-H`, `--config`; tests 5 → 22.

## 2026.12.005

- SSH to the collected hosts refuses a changed host key (`StrictHostKeyChecking=accept-new` instead of `no`, which still connected — i.e. also to an impostor). A new host is stored on the first connection.

## 2026.12.004

- Comments and tests in English; one README that matches the code (the old one described a configuration and dependencies that do not exist).
