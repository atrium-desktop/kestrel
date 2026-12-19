# ADR 0013: Role-aware Wi-Fi Direct client channels

- **Status:** Accepted
- **Date:** 2026-12-19

## Context

With the station on 5180 MHz, wpa_supplicant rejected the preferred
frequency before negotiation and the resulting P2P client joined at
2412 MHz. The radio marked 5 GHz channels NO_IR. A client joining an
existing group and an owner initiating transmissions have different
channel constraints. This observation gives no proof of peer 5 GHz support.

## Decision

The controller prefers an eligible associated non-DFS 5 GHz frequency.
The wpa_supplicant adapter passes the packaged read-only configuration
to CreateInterface for newly owned station interfaces. p2p_add_cli_chan
allows supplicant to consider client-only channels. Supplicant, the driver
and the peer retain authority over the actual operating channel. Preserve
existing interfaces and their administrator-provided configuration.

The session state machine allows one automatic-frequency retry for an explicit channel rejection
or negotiation status 7 (no common channels). Propagate permission,
authentication and unrelated failures. An unavailable configuration file
uses the existing creation path. Retry creation without the file on a
supplicant `UnknownError` to support older parsers.

## Consequences

A daemon restart can reuse an existing interface. Verify a fresh interface
with the packaged configuration before attributing a fallback to the peer.
Avoid regulatory overrides, mandatory group ownership and arbitrary fixed
channels. Those approaches can prevent legal client operation or break a
concurrent station connection. Applications own video policy and must
measure throughput independently of band.
