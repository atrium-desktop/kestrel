# ADR 0016 — One production wireless provider

- **Status** Accepted
- **Date** 2026-12-19

## Context

Station connections, hotspots and Wi-Fi Direct share radio ownership. A
service that selects its wireless provider from the set of D-Bus names
present at startup makes available operations depend on boot timing. It
also requires separate recovery and ownership rules for the same radio.
Kestrel needs predictable service activation, credential handling, capability
reporting and recovery after the wireless service restarts.

## Decision

The daemon constructs `WpaSupplicant` directly. The system service requests
`wpa_supplicant.service` and orders startup after it. A weak dependency
allows Kestrel to keep serving its API while the supplicant is unavailable.
The adapter follows ownership of `fi.w1.wpa_supplicant1` and discovers
interfaces again when the service returns.

The wireless settings describe initial enablement and a preferred device.
Unknown fields are configuration errors. L3 policy and credential storage
remain independently configurable.

Keep the station, AP and P2P ports. They isolate controller policy from
D-Bus details and support deterministic machine tests and fault injection.
Expose capabilities per device. A single provider still serves radios with
different combinations of security, hotspot and peer-to-peer support.

## Verification

Exercise startup, owner loss and recovery against the private-bus supplicant.
Check that the shipped configuration matches defaults and rejects unknown
wireless settings. Validate the service, public D-Bus policy and staged
installation. Use the isolated networkd suite to verify link teardown.
