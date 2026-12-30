# Changelog

## v0.2.5

- An audit run lists each computer's assigned policy and enabled protection modules (`policies.per_endpoint[]`). Through v0.2.4 only an internal run did. An audit run needs no API beyond Network. It makes the same calls as before, except that a run whose `collect` leaves out `endpoint-posture` now also calls `getManagedEndpointDetails` once per computer with the agent. Last scans and quarantined items are still written only at internal.
- The collector is built on epack v0.14.3.

## v0.2.4

- The collector is built on Go 1.27.5.
- The collector is built with Go 1.27.5, which fixes GO-2026-7038 in encoding/json and GO-2026-7049, GO-2026-7051 and GO-2026-7052 in net/http.

## v0.2.3

- The collector is built on epack v0.14.1 and Go 1.27.4. The test suite declares the checks it softens as waivers with a reason and an expiry date, including that no sandbox recording exists yet, and `make check` runs what CI runs.
- Each release attaches `epack-collector-bitdefender.manifest.json`, which the binary prints with `--describe`: every field the collector can write, with its label, summary, kind, topic and level, the vendor page that explains it where one does, and for each level the question it answers and the access it needs, from `docs/schema/levels.json`. The schema now gives every number and true-or-false value a kind and a topic, and most other fields too, with `context` for identifiers, timestamps and notes on the collection that no reviewer judges.
- An endpoint list row with no `id` or `machineType`, or an inventory item with no `id`, `name` or `type`, fails the read with `invalid_response`, since the collector cannot tell which computer the row is. So does a page of `getQuarantineItemsList` without `pagesCount`.
- Gaps now cover each value the collector left out or counted as unknown. A computer with no `operatingSystemVersion` counts under `unknown` in `fleet.devices_by_os`, with a `partial` gap. A policy with no `applied`, and a quarantined item with no `actionStatus`, leave that value out with a gap. A quarantined item with no `endpointId` is left out of `quarantine.per_computer` with a `partial` gap. A module sent as null is left out of a device's `protection_modules`, and the antimalware module's `healthy` is left out when the license or signature state is missing, each with a gap. When a protection percentage is left out because a value was missing, its `metric_coverage` entry gets the same `partial` gap.

## v0.2.2

- The collector is built on epack v0.12.2.

## v0.2.1

- The collector is built on epack v0.11.0.
- The collector is built on Go 1.26.11.
- A module missing from a computer's `modules` in `getManagedEndpointDetails` counts as not installed, since GravityZone lists the modules installed on the computer. A computer with no `antimalware` there counts against `protection.antimalware_installed_pct` and `protection.antimalware_healthy_pct`, and one with no `edrSensor` counts against `protection.edr_installed_pct`.
- When `getManagedEndpointDetails` has no agent license or signature state for a computer, or sends a module as null, each endpoint-posture percentage that needs the value is left out with a `partial` gap that counts those computers. `metric_coverage` counts them as unknown.
- A page of `getEndpointsList` or `getNetworkInventoryItems` without `hasMoreRecords` fails the read with `invalid_response`, so the values built from that list are left out with a gap.

## v0.2.0

- The collector is built on epack v0.10.0. The detailed artifact moves from `artifacts/bitdefender.json` to `artifacts/bitdefender.details.json`, the path epack's `ArtifactPath` gives it. A reader of the old path needs the new one
- A new file, `artifacts/bitdefender.endpoint-posture.json`, holds endpoint posture as `evidencepack/endpoint-posture@v1`, with `provider: bitdefender`. `collect` lists it as `endpoint-posture`, and the build file and `--capabilities` list its schema ID.
- The endpoint-posture file holds the share of computers with antimalware installed, antimalware healthy, and the EDR sensor installed. Antimalware counts as healthy when its module is on, the license is active, and the signatures are current. A computer without the GravityZone agent counts as not installed. At audit, the file adds the counts behind each share and one row per computer.
- Values GravityZone's API does not report are left out of the endpoint-posture file. These include the host firewall, screen lock, patching, MDM enrollment, EDR health, and a compliance verdict. Each has an `unsupported` gap, which does not make the run partial. `docs/overview.md` lists them.
- Disk encryption is left out of the endpoint-posture file with a `not_read` gap, which does not make the run partial either. GravityZone reports it in the Endpoint Encryption Status report of its Reports API, which the collector does not call. Disk encryption's `availability` reason is also `not_read`.
- `scope.discovery_complete` is false when an endpoint list holds more endpoints than the collector reads. When a failed call leaves it unknown, it is null with that call's gap.
- The collector now calls `getManagedEndpointDetails` once per computer with the agent at every level. It used to call it at `internal` only. With `collect: [details]` at `trust` or `audit`, the run skips these calls. They need the Network API, which the key already has.
- The collector now reads the computers in the Active Directory folder with `getNetworkInventoryItems`, as Bitdefender's API docs say to. `scope.total_managed_computers`, the compliance values, and the endpoint, policy, and quarantine rows include them. Each endpoint counts once. For a company with computers synced from Active Directory, these counts can go up. The call needs the Network API.
- When the Active Directory folder cannot be read, `scope.total_managed_computers` and the compliance values are left out with a gap. The rows from `getEndpointsList` stay, with a `partial` gap.
- Each operation in the collector result lists the GravityZone API it needs as `permission`, such as `network`. A gap from a denied call has that API as its `missing_permission`.
