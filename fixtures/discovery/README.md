# Discovery fixtures

Recorded UDP 10001 discovery replies. The test
`recorded_fixtures_parse_and_hold_only_documentation_addresses` in
`crates/auditor-collect/src/discovery/packet.rs` reads every `.hex` file here:
each reply must parse, and must hold only documentation MACs and addresses.

## Format

Files end in `.hex`. One reply per line, as lowercase hex. Lines that start
with `#` are comments; `apaudit discover --dump` writes one before each reply
to say what it is (protocol version, model, platform, firmware). Save its whole
output as one file, for example `uap-ac-pro.hex`.

## Redaction

Every file here must come from `apaudit discover --dump`, which redacts each
reply before printing it:

- MAC addresses become `00:00:5e:00:53:NN` (RFC 7042 documentation range).
- IPv4 addresses become `192.0.2.NN` (RFC 5737 documentation range).
- Hostnames, ESSIDs and user names become `x` characters.
- Model, platform and firmware text is kept, but any run of 12 or more hex
  digits in it becomes `x` characters.
- Every other record, including every type the parser does not decode,
  becomes `x` characters.

The same MAC or address gets the same label everywhere in one dump, and every
length stays the same, so a redacted reply parses the same way as the real
one. Before committing a file, check by eye that nothing private is left.

## Files

- `unifi-protect-uap-bridge.hex`: 12 UniFi Protect UAP bridges, v1 replies,
  recorded on the developer's network on 29 November 2026 (M2 hand test).
- `unifi-os-console.hex`: a UniFi OS console (UDM Pro), its v1 and v2
  (command 9) replies, recorded the same day after the redaction fix. Its
  port records, remote-access hostname, ID string and UUID are blanked.
