# lypy-switchd

`lypy-switchd` is a netlink control plane and operational toolset for OpenBCM network switches.

## Overview

The repository produces three standalone binaries with no external Rust crate dependencies:

- `lypy-switchd`: programs L2, L3, VRF, ECMP, ALPM, CoPP, ingress `tc` chain 100 wire ACLs, SPAN mirroring, MVRP packet trapping, and sFlow v5 telemetry directly from Netlink state into OpenBCM hardware tables.
- `lypy-ethtool`: inspects transceiver DOM telemetry, EEPROM fields, and port hardware state, and handles QSFP hot-plug and reset workflows.
- `lypy-mvrpd`: MVRP VLAN and FRR reconciler that stages interface and BGP fragments.

Platform-specific hardware integration is isolated behind the `SwitchBoard` trait in `src/boards/`.

## Installation

### Prerequisites

- Rust.
- OpenBCM SDK headers and built static archives.
- `bindgen` CLI (required when generating bindings at build time from `wrapper.h`).
- On the target switch, matching Broadcom BDE and KNET kernel modules loaded before starting `lypy-switchd`.

### Building

When the default `openbcm` feature is enabled, `build.rs` links static archives from `LYPY_OPENBCM_LIB_DIR` and generates `$OUT_DIR/bindings.rs` at build time:

```sh
LYPY_OPENBCM_LIB_DIR=/path/to/openbcm/lib \
LYPY_OPENBCM_SDK_DIR=/path/to/openbcm/sdk \
cargo build --release
```

Optional environment variables:

- `LYPY_OPENBCM_BINDINGS`: path to a pre-generated bindings file to copy instead of invoking `bindgen`.
- `LYPY_BINDGEN`: path to the `bindgen` executable (defaults to `bindgen` in `PATH`).
- `LYPY_OPENBCM_BINDGEN_EXTRA_FLAGS`: additional whitespace-separated clang flags passed to `bindgen`.

To compile and run the unit test suite without the OpenBCM SDK:

```sh
cargo test --no-default-features
```

### Deployment

1. Install the compiled `lypy-switchd`, `lypy-ethtool`, and `lypy-mvrpd` binaries (for example under `/usr/local/sbin/`).
2. Place daemon configuration under `/etc/lypy-switchd/` and interface definitions under `/etc/network/`.
3. Validate `tc` ACL batches offline with `lypy-switchd --check-tc <path>`.
4. Enable and start the corresponding `systemd` units (`lypy-switchd.service` uses `Type=notify` watchdog supervision, and `lypy-mvrpd.service` runs alongside it where dynamic VLAN registration is required).

## Day-Two operations

### Diagnostics socket

Query the running daemon over its read-only Unix diagnostic socket (`diag.sock`):

```sh
lypy-switchd --diag "tc-acl show"
lypy-switchd --diag "mvrp show"
lypy-switchd --diag "l3 defip"
lypy-switchd --diag "fp show"
lypy-switchd --diag "vlan"
lypy-switchd --diag "knet"
```

Hardware drop, CoPP, and per-queue CoS counters (including `RDBGC` programmable drop counters) are also exposed under `/run/lypy-switchd/`.

### Live reconciliation

Changes applied through `ifupdown2`, `tc`, and FRR propagate over Netlink and are reconciled incrementally without restarting `lypy-switchd`. Front-panel ports remain administratively down during initial bootstrap until Linux raises `IFF_UP`.

### Transceivers, mirroring, and telemetry

- `lypy-ethtool` reads optical DOM telemetry and supports QSFP hot-plug detection and hardware resets.
- SPAN mirroring sessions program destination ports dynamically via Netlink state.
- sFlow v5 flow and counter samples export directly to configured IPv4 or IPv6 collectors.
- `lypy-mvrpd --status` prints current dynamic VLAN registrations and pending hold-down timers.

### Watchdog and ENOBUFS recovery

`lypy-switchd` isolates `systemd` watchdog pings from slow hardware queries. If a Netlink socket reports `ENOBUFS`, the daemon performs an automatic full state resynchronisation from kernel dumps without manual intervention.

## Licence

The `lypy-switchd` source code is released under the MIT Licence; see `LICENSE`. OpenBCM SDK headers, static libraries, and BDE/KNET kernel modules are not included and must be obtained separately under Broadcom's own licence terms.
