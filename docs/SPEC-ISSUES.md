# Open spec issues

Questions that later milestones must settle in [`SPEC.md`](SPEC.md). They come from an independent review of the spec and from research done while planning M1 (28 November 2026). Items that M1 needed are already settled in the spec.

Each item gives the problem and the smallest change proposed. When a milestone settles an item, update `SPEC.md` and remove the item here in the same change.

## M3 Fixture capture

- **Aliases.** Record what the Integration API `model` field and the legacy API report for each of the four models. Discovery cannot supply them: the M2 hand test showed that adopted APs do not answer UDP 10001. Firmware download folders are hints only: `U7PG2` (shared by the AC Pro and AC Lite), `UAL6` (U6 Lite), `G7LR` (U7 Lite). This is also listed under "Assumptions to verify".
- **Firmware version formats.** Download URLs show builds such as `6.8.2.15592` and `8.8.14.20179`, while the reference DB stores `6.8.2`. Record the exact text each source reports, for the M5 comparison.
- **`DeviceState` values.** Confirm the ten `state` values against real responses.

## M4 Integration API client

- **`Collector` trait.** No signature yet: sync or async, `Send` bounds, and how a collector reports partial data and errors into `SourceResult`.
- **List and detail responses differ.** In the Network API v11.0.97 OpenAPI file, `GET /v1/sites/{siteId}/devices` returns `features` and `interfaces` as arrays of strings (`["accessPoint"]`, `["ports", "radios"]`), while the detail response returns them as objects (`features.accessPoint`, `interfaces.radios[]`). Controller mode step 4 ("whose `features` object contains `accessPoint`") fits only the detail shape. Proposal: filter the list on `features` containing `"accessPoint"`, and read radios from the detail call.
- **No link speed in the Integration API.** The detail `uplink` holds only `deviceId`; the statistics `uplink` holds only tx and rx rates. Link speed and duplex (HW-04) come from the legacy API alone, as the collector table already implies. Say so next to HW-04.
- **Other radio frequencies.** `frequencyGHz` can also be `0.9` or `60`, but `Band` has only 2.4, 5 and 6 GHz. Decide whether such radios are skipped silently or noted in `SourceResult`.
- **Paging limits.** `limit` defaults to 25 and allows at most 200. Add this to Controller mode step 3.
- **Site name or id.** `Audit.site` (`String`) and `ApIdentity.site` (`Option<String>`) do not say whether they hold the site name or the API `siteId`, and `--site` takes a name. Proposal: the name in both, plus `site_id: Option<String>` on `Audit`.

## M5 Checks and scoring

- **`scoring.toml` format.** Not defined yet. M5 defines it with the thresholds and penalties from the check tables.
- **Firmware comparison.** `FirmwareVersion` parsing and ordering for LC-02, once M3 has shown the formats (`6.8.2` against `6.8.2.15592`).
- **`Finding.forces` mixes override and cap.** Legacy forces Replace exactly; Vintage only rules out Keep, and verdict rule 4 can still give Replace. One `Option<Verdict>` cannot tell these apart. Proposal: `enum VerdictEffect { Exactly(Verdict), AtLeast(Verdict) }`, or drop the field and let the verdict rules read the findings.
- **LC-05 boundary.** "5 to 7 years: 10. 7 years or more: 20" overlaps at exactly 7 years. Proposal: "5 to under 7 years: 10. 7 years or more: 20", with years counted as whole years between the dates.
- **LC-03 and mixed radios.** The U6 Lite's 2.4 GHz radio is Wi-Fi 4 and only its 5 GHz radio is Wi-Fi 6. Say that LC-03 uses the model's `wifi_generation` only.
- **`CheckOutcome` in JSON.** It is not part of `Audit`. Decide whether it ever appears in an export; if not, it needs no stable JSON form.

## M6 Audit command and exports

- **Which discovery TLV fills `ApIdentity.model_raw`.** Discovery reports a platform code (`0x0C`) and a model in `0x14` (v1) or `0x15` (v2); `DiscoveredDevice` keeps all three. Adopted APs do not answer discovery (M2 hand test), so this matters only for unadopted devices. Real replies: Protect bridges sent `0x14` = `Unifi-Protect-UAP-Bridge` and `0x0C` = `UFP-UAP-B`; the UniFi OS console sent `0x15` and `0x0C` = `UDMPRO`.
- **The "Factory default" column of `discover`.** `0x17` is 1 on devices that UniFi Protect manages, even after weeks in service, so "Factory default: Yes" misleads. Rename the column (for example "Adopted by Network: No") or explain it, once the merge knows which devices the controller has adopted.
- **Show the reference DB model in `discover`.** Once the aliases are known (M3), `apaudit discover` could show the matched SKU through `RefDb::find_model`.
- **CSV needs firmware.** The CSV row has a firmware column, but `ApAssessment` holds no firmware and `Audit` holds no snapshots. Proposal: add `firmware: Option<FirmwareVersion>` to `ApAssessment`.
- **`refdb_version` is undefined.** Proposal: the `updated` date of the reference data in force, for example `"2026-11-28"`, plus `bundled` or `override` once M10 adds the override.
- **`--format json` scope.** Global option, or `audit` only? Does `refdb show --format json` exist?
- **Who writes export files.** "auditor-store is the only one that writes to disk" conflicts with `audit --json <file>` and `--csv <file>`. Proposal: "auditor-store is the only library crate that writes to disk; front ends may write export files the user names."
- **Where concurrency lives.** `run_audit` in `auditor-core` must run collectors concurrently with a per-AP timeout, which needs a runtime and a timer in a crate that does no IO. Proposal: the concurrent collection lives in `auditor-collect` or the front end, and `run_audit` takes the finished snapshots.
- **`cargo deny` in CI.** The Testing table lists `cargo deny check`, but CI does not run it and there is no `deny.toml`. Add it before the v0.1 tag, or remove it from the table.

## M7 Store and history

- **Loading old snapshots.** Snapshots are stored as JSON, and fields added later use `#[serde(default)]` (a type rule since M1). Add a test that loads a stored v1 snapshot after each change to the types.

## M8 Legacy API collector

- **`DeviceEvent` fields.** Define them from the captured events JSON.
- **Unit of `uplink.speed`.** Assumed to be Mbit/s, which `Uplink.speed_mbps` needs. Confirm from the capture.

## M10 Desktop detail

- **macOS Local Network privacy.** On macOS 15 and later, an app bundle needs Local Network permission to send a UDP broadcast (Apple TN3179); the CLI run from Terminal is exempt. The packaged app needs `NSLocalNetworkUsageDescription`, a signed bundle, and a message that tells the user to allow Local Network access when a send fails.
- **Local reference DB override.** Still open: the application-data directory and app name; which crate reads the file (`auditor-core` does no IO and `auditor-store` is described only as the writer); a crate to find the folder (for example `directories`, which is not in the tech stack table); what happens on an equal `updated` date, an invalid file or another `schema_version`; and whether `refdb show` and `refdb check` say which copy is in force.
- **Raw snapshot in AP detail.** The AP detail screen shows the raw snapshot, but views render the `Audit`, which holds no snapshots.

## M11 SSH collector

- **`LogMatch` fields.** Define them from recorded command output.
