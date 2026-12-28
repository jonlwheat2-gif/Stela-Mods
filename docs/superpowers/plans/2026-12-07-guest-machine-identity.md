# Guest Machine Identity (ECID-Derived Serial) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every Stela boot presents a stable, format-valid, never-registered machine serial (and Wi-Fi MAC) to guest macOS, derived deterministically from the machine ECID instead of the current all-zeroes syscfg fallback.

**Architecture:** `stela-loader`'s boot-bundle preparation already carries both the ECID (`Options.ecid`) and the operator syscfg map (`Options.syscfg`) into iBoot placeholder resolution (`resolve_placeholders` fills `/chosen serial-number` from `syscfg/SrNm/0x20,zeroes/0x20`). We add a pure derivation function there: when the ECID is present and nonzero and the operator did not supply `SrNm`/`WMac`, derived defaults are inserted (operator values always win), so the existing resolver, CLI `--syscfg` override, and dev-tool paths unchangedly consume them. `REVISION` is bumped so already-prepared bundles regenerate with the new identity.

**Tech Stack:** Rust (edition 2024, `no_std`+alloc compatible code via `stela_formats::sha256`), existing `stela-loader` boot-bundle tests.

**Spec:** `docs/research/icloud-integration-requirements.md` §3.4 (gap G1), §8 rung 4. Backups of the two files this plan modifies were taken before editing to `C:\Users\s3np4\AppData\Local\Temp\opencode\stela-identity-backup-20261207\` (verified byte-identical with `cmp`).

## Global Constraints

- Operator-supplied syscfg values always win: derivation only fills **absent** keys; a present-but-empty value is the operator's intent and is preserved.
- No ECID (or ECID 0): behaviour is exactly today's — zeroes fallback, and `handoff::apply_identity` keeps naming/refusing as it does now. Derivation never runs.
- Deterministic and domain-separated: same ECID ⇒ same serial/Wi-Fi MAC on every boot, every machine build; different ECID ⇒ different identity; serial and WMac streams must not share bytes (no cross-correlation).
- Serial format: 12 chars from `0123456789ABCDEFGHJKLMNPQRSTUVWXYZ` (32 symbols, no I/O/Q/U). Index by `byte & 31` (256 % 32 == 0, uniform). This matches the recipe's expectation (`syscfg/SrNm/0x20` pads to 32 bytes with zeroes, guest reads a C string).
- WMac: 6 bytes, Apple OUI `00:16:CB` + 3 derived bytes (unicast, locally invented low octets per Dortania ROM guidance).
- No new dependencies. SHA-256 via the already-imported `stela_formats::sha256`; code must stay `no_std`+alloc-clean (boot_bundle builds for `stela.efi`).
- Bump `boot_bundle::REVISION` 39 → 40 so prepared bundles regenerate.
- All codebase context via `trail` (skeleton/grep/ask), per standing instruction.

## Review Focus

- **ECID present, `SrNm` operator-supplied** (the `--syscfg SrNm=…` dev/CLI path): operator value must appear verbatim — a derived serial silently overriding it would break the existing dev test (`SrNm=4331`) and operator intent.
- **ECID absent**: placeholders still resolve to zeroes and no code path panics or invents an identity; existing tests with `ecid: None` (e.g. `lays_out_sptm_regions_and_patch_slots`) must pass unchanged.
- **Same ECID, different machines/tools** (installer CLI prepare vs `stela-dev` recovery boot): identity must be a pure function of ECID — no timestamps, randomness, or host data — or sign-in breaks across sticks.
- **Recipe size smaller than source**: `alternative_value` truncates/pads per existing rules; derived serial (12 bytes) must survive `syscfg/SrNm/0x20` intact, and a hypothetical shorter recipe must not panic.
- **Serial charset**: a derived char outside the allowed set (I/O/Q/U) would make the serial format-invalid to Apple's checkers; the mask-based mapping must be proven by test over many ECIDs, not by sampling one.

---

### Task 1: ECID-derived syscfg identity defaults in the loader

**Files:**
- Modify: `crates/stela-loader/src/boot_bundle.rs` (add `derived_syscfg_defaults` + stream helper next to `resolve_placeholders` ~L585–707; insert defaults in `resolve_placeholders`; bump `REVISION` 39 → 40 at L57)
- Test: `crates/stela-loader/src/boot_bundle/tests.rs` (add tests beside `fill_in_sources_follow_iboots_resolver` ~L388)

**Interfaces:**
- Consumes: `Options.ecid: Option<u64>`, `Options.syscfg: BTreeMap<String, Vec<u8>>` (`stela_formats::boot_bundle::schema::Options`, already imported as `Options`); `stela_formats::sha256(&[u8]) -> [u8; 32]` (already imported at boot_bundle.rs:33); `DeviceTree::{set_property, property, node_mut}` and `PlaceholderDecision` as used by the existing tests.
- Produces: `fn derived_syscfg_defaults(ecid: u64) -> BTreeMap<String, Vec<u8>>` returning exactly keys `"SrNm"` (12 ASCII bytes) and `"WMac"` (6 bytes, `00:16:CB` prefix). `resolve_placeholders` behaviour: absent keys filled from ECID when `ecid` is `Some(nonzero)`; present keys and the no-ECID case behave exactly as today.

- [x] **Step 1: Write the failing tests**

Add to `crates/stela-loader/src/boot_bundle/tests.rs`:

```rust
#[test]
fn derived_identity_is_stable_formatted_and_machine_bound() {
    let a = derived_syscfg_defaults(0x3618_0702_d36f_7cf9);
    let again = derived_syscfg_defaults(0x3618_0702_d36f_7cf9);
    assert_eq!(a, again);
    let serial = &a["SrNm"];
    assert_eq!(serial.len(), 12);
    assert!(serial.iter().all(|b| b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZ".contains(b)));
    assert_eq!(&a["WMac"][..3], &[0x00, 0x16, 0xcb]);
    assert_eq!(a["WMac"].len(), 6);
    let other = derived_syscfg_defaults(0x0d9d_4b7c_d07c_a9e5);
    assert_ne!(a["SrNm"], other["SrNm"]);
    assert_ne!(a["WMac"], other["WMac"]);
}

#[test]
fn placeholders_fall_back_to_the_ecid_identity_and_operators_win() -> Result<()> {
    let mut tree = DeviceTree::parse(&device_tree())?;
    let mut chosen = tree.node_mut("/chosen").unwrap();
    chosen.set_property("serial-number", b"syscfg/SrNm/0x20,zeroes/0x20\0".to_vec())?;
    // mark the new property a placeholder the way the fixture does (placeholder = true)
    // ... existing test helpers: set via tree API used at tests.rs:290
    drop(chosen);
    let options = Options { ecid: Some(0x3618_0702_d36f_7cf9), ..Options::default() };
    let decisions = resolve_placeholders(&mut tree, &options)?;
    let serial = derived_syscfg_defaults(0x3618_0702_d36f_7cf9)["SrNm"].clone();
    let value = tree.property("/chosen", "serial-number").unwrap().value.clone();
    assert_eq!(&value[..12], serial.as_slice());
    assert!(value[12..].iter().all(|&b| b == 0));
    assert!(decisions.iter().any(|d| d.resolution == "syscfg/SrNm/0x20: 12 bytes"));
    Ok(())
}
```

(Adjust the placeholder-marking lines to the exact helper the neighbouring tests use — see `boot_cpu_invalid_source_fields_refuse_before_any_state_is_written` ~L530–593 for setting `.placeholder = true` on a property added the same way. Add the operator-override and no-ECID variants as separate assertions in the same test or sibling tests: operator `syscfg: {"SrNm": b"OPERATOR1"}` ⇒ property starts `OPERATOR1`; `ecid: None` ⇒ property is all zeroes.)

- [x] **Step 2: Run tests to verify they fail**

Run: `cargo test -p stela-loader derived_identity_is_stable_formatted_and_machine_bound placeholders_fall_back_to_the_ecid_identity`
Expected: FAIL to compile (`derived_syscfg_defaults` not found) — the feature-missing failure.

- [x] **Step 3: Implement `derived_syscfg_defaults` and the fallback in `resolve_placeholders`**

In `crates/stela-loader/src/boot_bundle.rs`, next to `alternative_value`/`resolve_placeholders`:

- `fn identity_stream(domain: &[u8], ecid: u64, out: &mut [u8])` — fill `out` from consecutive `sha256(domain || ecid.to_be_bytes() || counter.to_be_bytes())` blocks (counter `u32`, starting at 0; assemble each block's input in a fixed stack buffer).
- `fn derived_syscfg_defaults(ecid: u64) -> BTreeMap<String, Vec<u8>>` — serial domain `b"stela/syscfg/SrNm/v1"`, 12 stream bytes mapped via `SERIAL_CHARS[(b & 31) as usize]`; WMac domain `b"stela/syscfg/WMac/v1"`, 3 stream bytes after `[0x00, 0x16, 0xCB]`.
- In `resolve_placeholders`, before the loop: if `options.ecid` is `Some(nonzero)`, clone `options` into an effective copy and `entry(k).or_insert(v)` each derived pair; pass the effective copy to `alternative_value`. No-ECID and present-key behaviour unchanged. Keep the existing signatures of `alternative_value`/`resolve_placeholders` (existing tests call them directly).
- Bump `REVISION` (L57) 39 → 40 with the comment's meaning unchanged.

- [x] **Step 4: Run the new tests and the boot-bundle suite**

Run: `cargo test -p stela-loader boot_bundle`
Expected: PASS, including pre-existing `fill_in_sources_follow_iboots_resolver`, `syscfg_recipe_lengths_truncate_pad_and_preserve_the_source`, `lays_out_sptm_regions_and_patch_slots` (ecid: None fixture unchanged).

- [x] **Step 5: Run the wider affected suites**

Run: `cargo test -p stela-dev --test boot boot_bundle_preparation` and `cargo test -p stela-cli`
Expected: PASS (dev test supplies `SrNm=4331` itself — operator path; CLI prepare path unchanged).

- [x] **Step 6: Verify on the real repo graph**

Run: `trail build .`
Expected: exit 0, 0 parse failures (loader code is in the graph). Also confirm via `trail grep --in crates/stela-loader "SrNm"` that the derived key shows up in the resolver path.

---

## Self-Review

- **Spec coverage:** Research §3.4 requires stable guest-visible serial (+MLB/UUID where slots exist). Trail evidence: the only identity syscfg slot the loader's templates resolve is `SrNm` (no MLB/UUID slots exist in loader DT handling — verified by trail grep, zero hits); `WMac` is the second identity-adjacent key with a real placeholder recipe. Both are covered. UUID/MLB derivation is explicitly out of scope until a slot that consumes them is found — noted here rather than silently dropped.
- **Step scan:** Each task step is one checkable action; test code is pinned by names/assertions, implementation by exact function signature + stream construction (the one algorithm the tests don't fully determine — charset mapping and domains are pinned above, which is what makes golden values stable).
- **Type consistency:** `derived_syscfg_defaults(ecid: u64) -> BTreeMap<String, Vec<u8>>` used identically in tests and implementation; keys/types match `Options.syscfg`.
- **Review Focus coverage:** operator-wins → Task 1 test variant; no-ECID → test variant + existing `ecid: None` suite; determinism → stability assertion; recipe truncation → existing `syscfg_recipe_lengths_*` test plus 12-byte assertion against `/0x20`; charset → charset assertion (extend to a loop over many ECIDs incl. 1 and u64::MAX in the property test to be thorough).
- **Proportion:** One task, ~60 lines of production code — plan is shorter than the code, as intended.

## Completion notes (2026-12-07, implemented natively in-session)

- Steps 1–4 and 6 done as written, with two corrections found by running the tests: the serial alphabet as first drafted had 34 symbols (included Q/U); corrected to the intended 32-symbol set (no I/O/Q/U) in code and test. Resolver decision strings report the **padded** length (`syscfg/SrNm/0x20: 32 bytes`, matching the pre-existing dev-test expectation), so the new tests assert 32 bytes.
- Step 4 required the intended golden update in `lays_out_sptm_regions_and_patch_slots`: `(REVISION, prepared_digest)` re-pinned to `(40, d239b129…)` (that fixture has `ecid: None`, so only the revision/manifest digest moved, as its comment prescribes). No commit step: this checkout is not a git repository.
- Step 5 partial: `cargo test -p stela-loader` passes (367 passed, 10 ignored, 0 failed; boot_bundle subset 18/18; `--no-default-features` builds; clippy clean; rustfmt clean). `cargo test -p stela-dev --test boot` and `-p stela-cli` could not build **on this machine** because cc-rs cannot find `clang` (README requires LLVM; none installed) — pre-existing environment limit, unrelated to this change; the operator-override path those suites exercise is covered at resolver level by the new loader test.
- Backups (pre-edit, `cmp`-verified) remain at `C:\Users\s3np4\AppData\Local\Temp\opencode\stela-identity-backup-20261207\`.
