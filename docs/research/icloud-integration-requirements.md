# iCloud / Apple ID integration in Stela — requirements, App Store loading, and Stela status

Research date: 2026-12-07. Codebase: `C:\Stela-TEST` (all code citations via `trail`).
Web citations are primary sources fetched for this document (Apple Developer /
Apple Support, Dortania OpenCore guides, open-source GSA implementations).
Confidence is stated per claim: **verified** (fetched primary source), **source-level**
(open-source implementation of a closed Apple protocol), **inference** (reasoned
from the above, not directly verified), **unknown** (could not verify publicly).

---

## TL;DR verdict

**The concrete target — the guest App Store front page loading — is not reachable
until five independent layers all hold simultaneously, and Stela today verifiably
has only the bottom two.**

1. **Guest IP transport** (ECM/NCM USB ethernet → host adapter → DHCPv4/SLAAC,
   DNS, IPv6): **EXISTS/PARTIAL** in Stela. This is the layer the *host-side*
   installer/signing already uses successfully.
2. **Guest TLS with correct wall-clock time**: **PARTIAL** — host TLS derives time
   from the same RTC handoff the guest gets, but guest-visible time correctness
   has not been demonstrated on a booted desktop (UNKNOWN).
3. **Stable machine identity** (serial/MLB/UUID/MAC as seen by guest macOS,
   identical across reboots): **MISSING as a coherent guest-visible identity**.
   Stela has a rock-solid *host-side* ECID machine identity (see §3), but no trail
   hit injects `IOPlatformSerialNumber`/MLB/UUID into the guest DT; the DT
   template's serial slot resolves to zeroes unless an operator supplies syscfg.
4. **SEP services completeness** (`take_unmodeled` surface): **PARTIAL** — real
   keystore/keybag/credentials/boot-policy model with persistent ECID-bound
   roots, but unmodeled SEP operations are explicitly *not echoed* back to the
   guest. macOS may tolerate that for boot/FileVault and refuse it for
   keychain/activation-adjacent flows. UNKNOWN until tested.
5. **GSA/Apple ID session + 2FA**: nothing in Stela implements or proxies this —
   correctly so: it is *guest macOS's own* `akd`/GSA stack that must do it, over
   items 1–4. Stela's job is to not sabotage it.

**Top gaps, ranked:**

| # | Gap | Why it blocks the App Store |
|---|-----|------------------------------|
| G1 | No stable guest-visible SMBIOS-equivalent identity (serial/MLB/UUID) | Dortania: invalid/absent serials are the #1 cause of iServices/App Store sign-in failure and account blacklisting |
| G2 | Guest ethernet is USB ECM, likely not `en0`/built-in | Dortania explicitly ties App Store trouble to missing/non-built-in `en0` |
| G3 | SEP unmodeled surface (`take_unmodeled`, ROM `unmodeled_security_operations_and_services_are_not_echoed`) | Keychain/credential persistence across reboots is unproven |
| G4 | Guest wall-clock correctness for TLS cert dates | Wrong date ⇒ TLS failure ⇒ "cannot connect to the App Store" with everything else healthy |
| G5 | APNs reachability from guest (persistent push connection) | Degrades push-synced services; 2FA *to this Mac as a trusted device* and some account flows depend on it; core sync mostly polls |
| G6 | No guest Wi-Fi radio; BT is host-passthrough-or-modeled | Kills Continuity/Handoff/AirDrop-class features (§5), not core iCloud/App Store |

**Where Stela is *easier* than a Hackintosh:** it runs the real arm64 kernel and a
real (translated) sepOS with ECID-bound persistent key roots, real NVRAM banks,
and Apple-personalized boot tickets via TSS. The activation/personalization path
is genuine, not spoofed around.

**Where Stela is *harder*:** arm64 macOS *enforces* that path. An Intel
Hackintosh never faces SEP message completeness, IMG4/LocalPolicy verification,
or ECID-bound personalization at runtime — it boots a native x86 kernel with a
spoofed SMBIOS table and patched kexts, and Apple's servers simply see a
plausible serial. Every SEP service the guest kernel asks for must be *answered
correctly* by Stela's model or the guest knows. See §7.

---

## 1. Apple ID authentication (GSA), 2FA, and APNs dependence

### 1.1 What sign-in actually is

Signing into an Apple ID on macOS is not an OAuth redirect: the guest's
account daemon (`akd`) speaks the **Grand Slam Authentication (GSA)** protocol
to `https://gsa.apple.com/grandslam/GsService2` — SRP-based password proof
(`s2k`/`s2k_fo` password schemes) yielding an identity token (`GsIdmsToken`),
then `…/GsService2/validate` completes the session. This is **source-level
evidence** (Apple publishes no GSA spec): the open-source client
JJTech0130/grandslam (`src/grandslam/gsa.py:267-499`, fetched) implements
exactly this: `authenticated_request()` POSTs to `GsService2`, `authenticate()`
requires `r["sp"] == "s2k"`, `trusted_second_factor()` GETs
`https://gsa.apple.com/auth/verify/trusteddevice` then `…/GsService2/validate`,
`sms_second_factor()` (unimplemented in that client) targets
`/auth/verify/phone/put?mode=sms` + `/auth/verify/phone/securitycode`.
PyDunk (nythepegasus/PyDunk, fetched) is a maintained fork "for communicating
with Apple's Grand Slam Authentication and relating APIs", including an
Anisette client (`PyDunk/utils/anisette.py`, fetched): Anisette headers
(`X-Apple-I-MD`, `X-Apple-I-MD-M`, `X-MMe-Client-Info`, serial, device id,
client time) are required on GSA requests — i.e. **Apple's servers expect a
device-attestation-shaped header set (serial-derived machine id, device UUID,
client time) on every auth request**. Confidence: high (two independent
implementations agree), but the server side is closed — exact validation
rules are **unknown**.

**Stela implication:** Stela does not (and should not) implement GSA. Guest
macOS generates Anisette from guest-visible identity + SEP-backed/IOPlatform
values. If those values are zeroes, unstable, or inconsistent, GSA is the
first place Apple can refuse — silently, as a generic sign-in failure.

### 1.2 Two-factor authentication

Verified (Apple Support, fetched:
https://support.apple.com/en-us/102660): on a new device sign-in requires
password **plus** a six-digit code "automatically displayed on your trusted
devices or sent to your trusted phone number"; after first sign-in the device
is not re-challenged unless sign-out/erasure/password change. Certain
services (Apple Pay, Sign in with Apple) *require* 2FA-enabled accounts.

- **Trusted-device push:** the code is *displayed on already-trusted devices*
  (iPhone, existing Mac). Delivery to those devices is via APNs push to
  *them* — Stela's guest does not need APNs for this leg when the guest is the
  *new* device being signed into. The new device (GSA client) triggers it via
  the `trusteddevice` endpoint above (source-level, grandslam `gsa.py:337-377`:
  comment "This will trigger the 2FA prompt on trusted devices").
- **SMS/voice fallback:** code to a trusted phone number; no APNs needed on
  the guest at all. This is the realistic fallback path for a headless/
  translation guest with no prior trusted relationship.
- **Once the Stela guest itself becomes a trusted device**, *future* new-device
  sign-ins (and Continuity unlock approvals) push to it — that leg *does* need
  guest APNs (§2). Confidence: inference from the trust model above.

### 1.3 Does sign-in need APNs?

First sign-in: **No** (HTTPS request/response to GSA endpoints suffices;
2FA prompt goes to *other* devices or SMS). Steady-state account health
(token refresh, push-triggered sync, Find My, iMessage registration refresh):
APNs is the wake-up channel; without it, clients fall back to polling and
some registrations expire. Confidence: medium-high (architecture-level
inference; Apple does not publish the guest `apsd` contract).

**Stela status:** GSA is guest-software business. Stela provides the transport
(§4) and identity/SEP substrate (§3). Nothing to build host-side; do **not**
build a GSA proxy.

---

## 2. APNs requirements for the guest

Apple's provider-side documentation (fetched title/URL; body is JS-rendered
and could not be scraped — treat protocol details as **medium confidence**):
https://developer.apple.com/documentation/usernotifications/setting-up-a-remote-notification-server/establishing-a-remote-connection-to-apns
— APNs is a **persistent HTTP/2 connection over TLS** from the provider;
Apple publishes CloudKit/APNs guidance at
https://developer.apple.com/documentation/cloudkit (fetched, title verified).

Device-side (guest `apsd`) specifics are **not** in that page and Apple
publishes no guest-side APNs contract — **unknown** from primary sources.
Well-established operational facts (confidence medium, from Apple enterprise
ports documentation history and universal deployment experience; the current
support KB number could not be fetched — 102772/HT202169 now resolve to
unrelated pages):

- Guest maintains a **long-lived TLS connection** to APNs (`*.push.apple.com`),
  historically TCP **5223** (with 443 fallback in managed/captive networks).
- Firewalls must allow **outbound** persistent connections; idle NAT state
  expiry kills the channel — clients handle this with keepalives/reconnect.
- IPv6: APNs endpoints are dual-stack; a guest with only link-local IPv6
  should fall back to IPv4. No evidence Apple *requires* IPv6 for APNs.

**Without APNs:** iCloud Drive/Photos/Mail sync degrade to poll intervals
(minutes, and bursty), iMessage/FaceTime registration and incoming-call wake
break, Find My location updates stop, 2FA *prompts to this Mac* never arrive.
Core sign-in and HTTPS sync do **not** break entirely. Confidence: inference.

**Stela status (§4 evidence):** guest frames are relayed verbatim to a host
adapter (`GuestNetwork::transmit`/`deliver`,
`crates/stela-boot/src/engine/network.rs:L1045-L1089`), so a persistent guest
TLS connection *can* be carried — NAT/firewall behaviour is the host LAN's,
identical to any PC. Whether the guest `apsd` reconnect logic survives
Stela's frame relay timing/MTU is **UNKNOWN** (needs on-guest test; ECM
`MAX_SEGMENT=1514`, `crates/stela-soc/src/usb/ecm.rs:L79`).

---

## 3. Device identity, activation, personalization, and the SEP

### 3.1 The identity set Apple/GSA/IDS look at

From Dortania's iServices guide (fetched, primary for the Hackintosh
community — https://raw.githubusercontent.com/dortania/OpenCore-Post-Install/master/universal/iservices.md):
required items are **MLB (board serial), ROM (= MAC address, lowercase, no
colons), SystemProductName, SystemSerialNumber, SystemUUID**; ROM must use an
Apple OUI (e.g. `00:16:CB`) with invented low octets, or the real NIC MAC;
serials must be *generated-valid* (pass `macserial`/GenSMBIOS format and
Check Coverage must return "unable to check coverage" or "Purchase Date not
Validated", never a real registered purchase date). The guide warns that
brand-new Apple IDs "will almost certainly not work" with generated serials,
that over-checking serials rate-limits, and that repeated bad attempts end in
a **Customer Code error** = account blacklisted until the user phones Apple.

On real arm64 hardware the equivalents are: `/chosen unique-chip-id` (ECID),
`IOPlatformSerialNumber` (serial, sourced from syscfg `SrNm`),
`IOPlatformUUID` / `/chosen` UUID slots, MLB equivalent in syscfg, and the
en0 MAC (`WMac` syscfg / wifiaddr+macaddr DT placeholders). Confidence: high
for the Hackintosh set (fetched); medium for the arm64 mapping (inference
from DT/syscfg evidence below).

### 3.2 Personalization (IMG4/IM4M) — Stela: EXISTS (host-side, at install/boot)

Stela already does the real thing: it asks Apple TSS to personalize boot
objects for its ECID — `root_ticket_request` sends `ApECID`+`ApNonce`
(`crates/stela-runtime/src/restore/tss.rs:L173-L232`), `Ticket::personalized`
rejects tickets naming another ECID or wrong nonces
(`crates/stela-runtime/src/restore/ticket.rs:L122-L166`, tests
`a_personalized_ticket_must_name_this_devices_ecid`,
`a_nonce_bound_ticket_must_name_the_sent_nonces`), and the loader consumes
IM4M manifests + trust caches (`crates/stela-loader/src/boot_bundle.rs:L757-L961`
`assemble`, `crates/stela-loader/src/boot_policy.rs:L224-L415` `apply`).
The boot engine refuses to boot an install whose ticket/state names a
different ECID (`crates/stela-boot/src/engine/start.rs:L384-L616`
`open_host`, `crates/stela-runtime/src/machine/mount.rs:L661-L724` `add_sep`).

This is **genuinely easier than Hackintosh**: Apple personalized the boot
chain for Stela's ECID with its own signing service. There is no equivalent
step on Intel — and no equivalent enforcement either (§7).

### 3.3 ECID machine identity — Stela: EXISTS and is the strongest asset

- Per-machine random nonzero ECID, drawn once, kept for the machine's life:
  `crates/stela-cli/src/setup/ecid.rs:L1-L36` (`parse_ecid`, fresh random),
  `crates/stela-cli/src/setup/machines.rs:L67-L346` (`machine_ecid`, `add` —
  refuses a second ECID for an existing install),
  `crates/stela-cli/src/setup/state.rs` (state backup names ECID+serial).
- Injected as iBoot composes it: `apply_identity` writes
  `/chosen unique-chip-id, die-id, unique-device-id` from the ECID
  (`crates/stela-loader/src/handoff.rs:L253-L294`), test
  `the_ecid_fills_the_identity_slots_as_iboot_composes_them` (L660-L694).
- SEP roots are derived from and bound to that ECID:
  `Roots::provisioned` *requires* "a nonzero ECID from /chosen unique-chip-id"
  (`crates/stela-soc/src/sep/keys.rs:L36-L58`), UID/GID derivation is
  machine-bound and stable (`uid_is_stable_machine_bound_and_separate_from_the_group_domain`,
  keys.rs tests L100-L127, test ECID `0x0d9d4b7cd07ca9e5`).
- SEP state on the machine-state partition is ECID-checked on open; a foreign
  ECID is named and refused rather than silently reprovisioned
  (`crates/stela-soc/src/sep/state.rs:L210-L261` `open`,
  `recorded_ecid` L84-L92;
  `crates/stela-soc/src/sep/store.rs:L133-L197` `provision`/`open`/`authentic`,
  rollback/tamper tests L565-L592).

### 3.4 The guest-visible identity gap — Stela: MISSING (top gap G1)

Trail finds **no injection** of serial/MLB/UUID for the guest:
`IOPlatformSerialNumber` appears only in a log-mask list
(`crates/stela-contracts/src/masked.rs:L80-L81`) and a comment
(`crates/stela-loader/src/apple_device_tree/assigned.rs:L16`). What exists:

- DT template placeholders resolve syscfg keys: `serial-number` =
  `syscfg/SrNm/0x20,zeroes/0x20` (`crates/stela-dev/tests/boot.rs:L126`),
  MAC from `macaddr/wifiaddr,syscfg/WMac/6`
  (`crates/stela-loader/src/apple_device_tree.rs:L463` fixture,
  `crates/stela-loader/src/boot_bundle/tests.rs:L277-L287`).
- Syscfg values are operator-supplied CLI options (`--syscfg SrNm=...`,
  `crates/stela-cli/src/boot.rs:L470-L495` `Prepare`), resolved in
  `alternative_value`/`resolve_placeholders`
  (`crates/stela-loader/src/boot_bundle.rs:L585-L707`); **if not supplied, the
  resolution is zeroes** ("no listed source was supplied, and no syscfg
  keybag provider is modelled").

So a default Stela boot likely presents a **zero/garbage serial** to guest
macOS — precisely the condition Dortania identifies as causing iServices
failure and account risk. Whether the *installed* macOS later writes a real
serial into NVRAM/syscfg (real Macs hold serial in firmware/NVRAM-backed
syscfg) is **UNKNOWN** — Stela's NVRAM model exists (below) but no code path
was found that provisions SrNm/MLB from the ECID. This is the single most
valuable piece of new work: derive a *format-valid, never-registered* serial
+ MLB deterministically from the machine ECID (HMAC, domain-separated,
exactly as SEP keys already derive UID/GID), store them in the machine-state
partition alongside the ECID record, and fill the SrNm/WMac syscfg slots and
any `/chosen` serial/UUID slots from it on every boot. Deterministic-from-ECID
keeps identity stable across reinstalls of the stick and unique per machine
— the two properties Dortania's generate-once workflow achieves manually.

### 3.5 What the SEP must do for sign-in to persist

- **Keystore/keybag** (`sks`): volume keys, system keys, passcode-wrapped
  keybags. Stela: substantial model — `KeyStore` service
  (`crates/stela-soc/src/sep/keystore.rs:L196-L350`), keybag with ACM link
  (`request_linked`, L399-L419), volume-key commands incl. keychain item keys
  (`crates/stela-soc/src/sep/keystore/volume_key.rs:L212-L375`, 
  `keychain.rs:L34-L69` KC_WRAP/KC_UNWRAP under a class key; note
  `UNBOUND`: "keybag handles are not interpreted" — keychain keys are
  class-bound but not handle-bound to a real keybag, a fidelity gap).
- **Credential manager (ACM, `scrd`)**: password/passcode credentials gating
  keybag unlock. Stela: modelled contexts/credentials/policy verify
  (`crates/stela-soc/src/sep/credentials.rs:L1-L175`,
  `credentials/acm.rs:L242-L341` `execute`), with explicit limits: global
  credential set unmodeled (L422-L430), credential *types* beyond
  passphrase/passcode-validated refused in `add` (L521-L570), policy ACL
  parameters (age limits) not evaluated (L572-L610), biometry/watch
  credentials do not exist on this machine (`credentials/policy.rs:L38`).
- **Boot policy / LocalPolicy (`pnon`)**: nonce/commitment store, AP slots —
  modelled (`crates/stela-soc/src/sep/boot_policy.rs:L115-L185`,
  `store.rs:L247-L352`); other OS types return NOT_SUPPORTED by design (test
  `the_os_type_is_not_supported`).
- **Persistence**: nonce store + system/policy key roots persist in the
  machine-state partition (`store.rs` Backend `load`/`commit` L65-L76;
  `state.rs` roots area `STSEPR01`/`STSEPI01` records L35-L92). Volatile
  fallback is fresh each boot (`state.rs` test
  `a_volatile_store_is_fresh_each_each_time` → `a_volatile_store_is_fresh_each_time`).
  **If a real install ever runs with a volatile SEP backend, every reboot is
  a new SEP — keychain, FileVault credentials and any SEP-wrapped account
  secrets die each boot.** Verify the installed-boot path always opens the
  persistent backend (UNKNOWN from trail alone; the refusal paths in
  `start.rs:open_host` suggest it does).
- **The unmodeled surface**: `Sep::take_unmodeled`
  (`crates/stela-soc/src/sep.rs:L172-L174`) drains diagnostics for operations
  the model refuses; ROM explicitly does not echo unmodeled security
  operations/services (`crates/stela-soc/src/sep/rom.rs:L353-L384`
  `unmodeled_security_operations_and_services_are_not_echoed`). Guest macOS on
  real hardware *will* call SEP services beyond boot+keystore during account
  setup (AltSecurity/CSP-adjacent keychain sync enrolment is the known
  example class; whether sepOS on macOS serves iCloud Keychain escrow
  directly or via XPC to a kernel SEP client is **unknown** from public
  primaries). Each refusal is a potential account-setup stall that Intel
  Hackintosh never encounters because there is no SEP to refuse.

**Activation Lock** prerequisites (real arm64): a personalized,
ECID-consistent boot + SEP + serial that Apple activation servers accept,
and (for Find My/Activation Lock enrolment) an Apple ID session. Stela has
the first two genuinely; the third is gated on §3.4. Do not enrol a real
user's Activation Lock against a generated serial until §3.4 lands (see risks).

### 3.6 NVRAM — Stela: EXISTS (real banks)

Persistent NOR NVRAM banks are published to the guest
(`crates/stela-loader/src/nvram.rs:L48-L130` `publish`: `nvram-proxy-data`,
`nvram-bank-size/count/current-bank`, `anvram` node; patches at
`boot_bundle/patches.rs:L189-L211`), and iBoot boot-volume selection reads
the same banks (`crates/stela-loader/src/boot_selection.rs:L1-L81`). This
matters because Dortania (iservices.md, "Verifying NVRAM"): "NVRAM is crucial
… iMessage keys and such are stored in NVRAM. Without NVRAM, iMessage can
neither see nor store keys" — and its NVRAM test is literally `nvram myvar`
surviving reboot (https://raw.githubusercontent.com/dortania/OpenCore-Post-Install/master/misc/nvram.md,
fetched). Stela's model should pass that test; verify on-guest (cheap test,
§8 rung 2).

---

## 4. Network prerequisites

### 4.1 Transport: guest ECM/NCM over a host adapter — EXISTS, with an en0 caveat

- Guest gadget: CDC-ECM/NCM in `crates/stela-soc/src/usb/ecm.rs` (`Ecm::new(mac)`,
  `with_model`, descriptors `descriptors(mac, model)` L229-L337; NCM submodule
  L49; multicast/packet-filter/statistics L660-L724; carrier follows host
  `set_carrier` L395-L402, test `the_guest_link_follows_the_host_carrier`).
  Module identity is Apple's internal USB module shape
  (`the_modeled_function_is_apples_internal_usb_module` analogue is in HCI;
  ECM tests: `descriptors_present_a_cdc_ethernet_control_model_adapter`).
- Wiring: a *dedicated* host adapter is kept for the guest
  (`GuestNetwork::open` refuses if none left,
  `crates/stela-boot/src/engine/network.rs:L843-L880`; comment L728-L729:
  "The adapter keeps the host adapter's station address, so the guest is that
  adapter on the host's network") — i.e. **guest MAC = host NIC MAC**. That is
  excellent for Dortania's ROM rule (real NIC MAC ⇒ real ROM, no invented OUI
  needed) and means the LAN sees one station. It also means Wi-Fi host NICs
  are not usable this way (host drivers are wired Intel/Realtek/Broadcom/
  Aquantia/Atheros + USB ethernet per README; Wi-Fi host support exists deep
  in `crates/stela-driver-net/src/wifi/` 434 files but README states "Wi-Fi:
  None currently supported" for the boot path — the guest-network path uses
  wired `Link`s; classify host Wi-Fi for guest use as **PARTIAL/UNKNOWN**).
- Guest-visible interface numbering: a USB ECM device on macOS enumerates as
  a USB ethernet (`en1`/`en2`… typical), **not** built-in `en0`. Dortania:
  "If you have trouble using the App Store, you may need to fix En0" and
  en0 must be present *and marked built-in*; fixes are deleting
  NetworkInterfaces.plist, or NullEthernet+SSDT-RMNE fake en0, or
  `built-in` DeviceProperty on the real NIC. **This is gap G2** and the most
  likely single cause of "blank App Store / cannot connect" *even with
  perfect IP/DNS/TLS*. Whether modern macOS (the M2-era releases Stela boots)
  still hard-requires built-in en0 for the Store is **unknown** — Dortania's
  guidance persists across versions, and deciding it needs one on-guest
  experiment (§8). No trail evidence of a built-in/USB-ethernet identity
  tweak in the DT for the guest ECM.

### 4.2 Host-side stack (installer/signing) — EXISTS and proven by design

Host networking is a full smoltcp stack (`crates/stela-runtime/src/platform/net/stack.rs`:
DHCPv4 client L297-L350, DNS socket, `update_dns` from DHCP/RDNSS
`stack/automatic.rs:L30-L56`, IPv6 SLAAC w/ DAD `probe_ipv6` L95-L193,
`ipv6_ready`/`ipv6_global_ready` L59-L69) with HTTP client + TLS for TSS
(`HostNetwork::post_url/download/check_url`,
`crates/stela-boot/src/engine/network.rs:L424-L517`; TSS `exchange` to Apple
signing L647-L704; TLS time from RTC handoff,
`crates/stela-boot/src/engine/network/security.rs:L13-L59` `native`).
The CLI installer downloads IPSWs over HTTPS
(`crates/stela-cli/src/setup/medium/download.rs`, `restore.rs:L32-L42`
https-only URLs) and even maps cert-date errors to "your clock is wrong, not
the network" (`crates/stela-cli/src/net.rs:L98-L316`). **Distinguish clearly:
all of this is host-side. It proves the PC + LAN + DNS path, and it is the
reason personalization works. It says nothing about guest macOS networking**
beyond frame relay.

### 4.3 Guest-side prerequisites (guest macOS's own stack, Stela must not break)

- **DHCPv4 or SLAAC IPv6 + RDNSS/DHCP DNS:** guest gets frames verbatim;
  its own DHCP client runs against the host LAN (Stela even logs unanswered
  guest DHCP, `GuestNetwork::report` diagnostics,
  `network.rs:L949-L1009`, `GuestDhcp` L763). Stateful DHCPv6 unsupported
  host-side (NO_LEASE string, L45) — guest SLAAC still works via RA.
- **Time/clock for TLS:** guest wall clock derives from the PMU RTC model
  (`RtcClock`, `crates/stela-soc/src/pmu/clock.rs:L107-L307`; SMC keyr/clkm
  binding `crates/stela-soc/src/smc/rtc.rs:L10-L24`, `Smc::bind_rtc`
  `smc.rs:L491-L511`) anchored to a firmware wall sample
  (`crates/stela-boot/src/system.rs:L836-L1143` `load`/`read_rtc`;
  `place_devices` WallClock `crates/stela-boot/src/engine/start.rs:L1791-L1814`).
  Host TLS uses the identical anchor (`security.rs:L13-L33`). Design intent
  is clearly correct-date; drift between guest TSC rate and wall rate is
  actively reported (`CLOCK RATE`, `engine/run.rs:L2039-L2065`). Classify
  **PARTIAL**: mechanism exists, on-guest date correctness UNKNOWN.
- **Captive portal:** macOS probes a captive-portal endpoint
  (well-known `captive.apple.com` behaviour — inference, not fetched) over
  the guest link; behind a portal the Store/GSA will fail until the *host
  LAN* authenticates. Stela has no captive handling (trail: zero hits for
  "captive" in 4963 files) — correct layering: it's the LAN's problem, same
  as any Mac. Note only.
- **Apple endpoints:** GSA (`gsa.apple.com`), App Store (`itunes.apple.com`/
  `apps.apple.com` + `mesu.apple.com` for softwareindex — inference from
  deployment knowledge, not fetched), APNs (`*.push.apple.com`). All are
  plain DNS+TLS from the guest's perspective; no special ports beyond §2.
  Host firewalls blocking 5223 degrade push only (§2).

---

## 5. Feature split: core iCloud vs radio-dependent Continuity

| Feature | Needs | Guest-visible hardware in Stela | Verdict |
|---|---|---|---|
| Apple ID sign-in, GSA session | HTTPS + identity + SEP (§§1,3) | — | **In scope** (the App Store milestone) |
| App Store browse/download | Sign-in session + en0 (§4.1) + TLS time | ethernet only is fine *if* en0 issue resolves | **In scope — culminating milestone** |
| iCloud Drive, Photos, Mail/Contacts/Calendars sync | HTTPS sync (poll-tolerant) | — | **In scope** after sign-in |
| iCloud Keychain sync | HTTPS + SEP-wrapped escrow (§3.5) | needs SEP completeness | **In scope, gated on G3** |
| iMessage/FaceTime registration | HTTPS registration + stable identity + NVRAM keys | — | In scope-ish; most identity-sensitive (Dortania's whole guide) |
| Find My / Activation Lock | APNs + identity + SEP | — | Partial; enrolment risk (§9) |
| Handoff, Universal Clipboard | BLE advertisement/scanning + AWDL (Wi-Fi) | BT see below; **no guest Wi-Fi/AWDL** | **Out of scope** |
| AirDrop | AWDL Wi-Fi peer-to-peer (+BLE discovery) | no guest Wi-Fi | **Out of scope** |
| Continuity unlock (Watch/iPhone approve Mac sign-in) | BLE + APNs to guest | BT maybe; APNs maybe | **Out of scope** realistically |
| Personal Hotspot (iPhone↔Mac) | Wi-Fi radio (Mac joins phone AP) or USB tethering | no guest Wi-Fi | **Out of scope** (USB tether is a phone-side feature, not modelled) |

**Wi-Fi guest-visible:** none. `crates/stela-soc/src/usb/` has zero
wifi/wlan hits (trail, 17 files); the DT hides unserved clients incl. wlan
services (`crates/stela-loader/src/devices.rs:L339-L423` `hide_unmodeled`,
`REQUIRED_SERVICES` wlan/amfm L152) — i.e. the guest is deliberately not
shown a wireless card it cannot drive. The large host Wi-Fi driver tree
(`crates/stela-driver-net/src/wifi/`) serves host-side purposes only.
README agrees: "Wi-Fi | None currently supported" (host-boot requirement
table). A Mac mini (the personality Stela presents) has Wi-Fi+BT in reality;
Stela presents neither as a guest radio — acceptable for core iCloud, fatal
for Continuity.

**Bluetooth guest-visible:** better than the README suggests. A USB HCI
gadget presents as Apple's internal module (`crates/stela-soc/src/usb/hci.rs:L313-L397`
`APPLE_MODULE` identity, `modeled` L407-L430; model answers HID/BT commands
through the same pipes, tests L1043-L1086) with a full HCI command model
(`usb/hci/model.rs:L696-L1168` `execute`, LE states, advertising/inquiry) and
**host passthrough** when a real controller exists (USB HCI or Intel/Broadcom
PCIe: `crates/stela-boot/src/engine/bluetooth.rs:L1-L113`
`HostBluetooth::first`/`transmit`/`receive`; engine wiring
`engine/start.rs:L3284-L3498`, DT transport-encoding fixup L53-L74). Fallback
when no host BT: the model alone (`HostBluetooth::modeled`, kind=`Model`) —
bluetoothd gets its interfaces (`hci.rs` test
`the_configuration_has_the_interfaces_bluetoothd_requires`) but there is no
air. So: BT pairing stack may fully initialize; BLE *radio* features work
only with a real host controller passed through. Classify **PARTIAL**.

---

## 6. Hackintosh prior art mapped to Stela (Dortania failure modes)

Source: Dortania OpenCore Post-Install *Fixing iMessage* (iservices.md,
fetched in full) + *Emulated NVRAM* (misc/nvram.md, fetched). Symptoms below
are the community-canonical ones the user asked about; Dortania names causes
for the first three categories explicitly; download-stall mapping is
inference (marked).

| Symptom | Dortania cause(s) | Stela status |
|---|---|---|
| **Blank App Store** (window chrome, no content) | en0 missing/not built-in ("may need to fix En0"); invalid serial/ROM; NVRAM broken | **G2 likely**: USB ECM ≠ built-in en0 (UNKNOWN severity). **G1**: zero serial likely. NVRAM model EXISTS (§3.6) |
| **"Cannot connect to the App Store"** | Same identity set; plus (general Hackintosh lore, consistent with Dortania's emphasis) wrong system clock ⇒ TLS cert rejection, broken DNS | **G4**: clock mechanism exists, correctness unproven. DNS: guest stack's own, over relayed frames — should work if LAN works |
| **Sign-in loop** (accepts password, asks again / 2FA again after reboot) | NVRAM not persisting (keys wiped each boot — Dortania: iMessage/iServices keys live in NVRAM); identity *changing* between boots (regenerated serials); stale iCloud caches (their fix deletes `com.apple.iCloudHelper`, `imagent`, `identityserviced` caches + Keychain iServices items) | **G3/G1**: if SEP backend were volatile or syscfg zeroes flickered, identical symptom. Stela's persistent ECID/SEP/NVRAM design is correct *if* the installed-boot path always opens persistent stores (verify, §8 rung 2) |
| **Customer Code error** (account blacklisted) | Repeated attempts with bad identity; new Apple ID + generated serials; fix = phone Apple Support with a payment-legitimized account | **Real risk in Stela** until G1 fixed: a zero serial + fresh identity may be *worse* than a generated-valid one. Never hammer sign-in attempts against a test account (§9) |
| **Downloads never start** (inference) | Store purchase/validation requires a healthy Apple ID session (which the above break) and time-valid TLS to the store/CDN; a session that *looks* signed-in but fails validation stalls at "waiting…" | Same roots as blank/cannot-connect; no separate Stela-specific cause identified |

Dortania's required identity set and checks (all fetched): generate
serial+MLB with GenSMBIOS/macserial for your `SystemProductName`; verify at
checkcoverage.apple.com (want "unable to check coverage", avoid real
purchase dates — a "Purchase Date not Validated" serial risks collision if
the real machine ever activates); ROM = lowercase MAC without colons, Apple
OUI `00:16:CB` or real NIC MAC; fresh UUID via `uuidgen`; ensure en0 exists
and is built-in (else delete NetworkInterfaces.plist + preferences.plist,
or NullEthernet SSDT, or `built-in=<01>` on the NIC); verify NVRAM with the
`nvram myvar` reboot test; reset NVRAM and delete stale iServices caches/
prefs/Keychain items between attempts; enable 2FA; expect brand-new Apple
IDs to fail ("almost certainly not work") and prefer an account with
existing Apple hardware/purchases. **Every one of these has a Stela analogue
in §§3–4 — and Stela currently satisfies only the NVRAM one by construction.**

---

## 7. Classic Hackintosh vs Stela — where the difference cuts both ways

| Dimension | Classic Hackintosh (Intel, OpenCore) | Stela (real arm64 kernel + modelled M2 SoC) |
|---|---|---|
| Kernel | Native x86_64 macOS, patched kexts (WhateverGreen, Lilu…) | Real arm64e macOS, AArch64→x86-64 translated, no kext patching concept |
| Identity | Spoofed SMBIOS table in `config.plist` PlatformInfo; generated serials **accepted today, demonstrably working** with ethernet + correct time (Dortania's entire premise) | DT/syscfg-resolved identity; ECID genuinely personalized by Apple TSS — but serial/MLB currently zeroes unless supplied (§3.4) |
| SEP | **None** on almost all Intel hardware. macOS runs with SEP-less paths (no FileVault SEP enrolment, software keychain). Apple servers cannot tell — or do not care — for GSA/Store | **Real sepOS, translated, on a modelled mailbox.** Keystore/ACM/boot-policy must answer *every* guest SEP call correctly, forever, across all macOS versions. `take_unmodeled` surface (`sep.rs:L172-L174`, ROM refuse-to-echo `rom.rs:L353-L384`) is a permanent fidelity tax with no Hackintosh equivalent |
| Activation/personalization | Largely bypassed: x86_64 bootloaders/OpenCore present a plausible machine; IMG4 personalization for Intel was global (non-ECID) manifests | Enforced and genuine: ECID+nonce-bound IM4M, LocalPolicy in SEP, SIP/SSV… Stela *passes* this (TSS tickets verified in `ticket.rs`), which is reassuring — but any gap (nonce store, policy slot) is a boot failure, not a shrug |
| iCloud/App Store today | **Works** with: generated-valid serial+MLB+UUID, ROM=real MAC (or Apple-OUI), built-in en0 ethernet, working NVRAM, correct clock. No SEP, no BT/Wi-Fi needed for core services (Dortania: en0 "can be Wifi, ethernet or Thunderbolt — the type doesn't matter") | Must reproduce *all* of those conditions through a DT+syscfg+USB-gadget stack, **plus** keep a translated SEP perfectly happy. Strictly more ways to fail |
| Where Stela wins | — | Persistent ECID-bound SEP roots (keychain/FileVault can be *real*); real NVRAM encoding the guest itself manages; genuine TSS personalization; host NIC MAC = guest MAC (ROM rule satisfied for free); deterministic identity *can* be derived from ECID forever (Hackintosh serials are hand-copied config and drift) |

**Net:** a Hackintosh proves Apple's servers accept "well-formed identity +
ethernet en0 + right time + persistent NVRAM" with *no SEP at all*. That is
encouraging for Stela's server-facing side: GSA/Store almost certainly do not
cryptographically require a real SEP (they can't — millions of Hackintoshes
sign in). The SEP-completeness risk is therefore mostly **guest-internal**
(macOS may refuse local operations — keychain unlock, FileVault, some
account enrolment steps — when SEP calls fail), not server-side rejection.
Confidence: high for the Hackintosh premise (Dortania fetched); medium for
"servers don't require SEP" (inference from Hackintosh success at scale).

---

## 8. Phased bring-up ladder (testable, App Store load as culmination)

Each rung has a pass test that does not require the next rung. **Do not move
up on hope** — especially never retry Apple ID sign-in (rung 5+) to "see if
it worked this time" (§6 blacklist risk).

0. **Installer HTTPS (host) — EXISTS.** Test: fresh `stela` install downloads
   IPSW + firmware over HTTPS and TSS-personalizes (`exchange` to
   gs.apple.com, `engine/network.rs:L647-L704`). Already the proven path.
1. **Guest IP link.** Boot installed macOS with `--guest-network`; in guest:
   System Settings shows the USB ethernet with a DHCP IP, correct DNS.
   Pass = `ping` LAN + gateway; fail ⇒ ECM/host-adapter wiring
   (`GuestNetwork::open` refusal line in boot log).
2. **Guest HTTPS + time + NVRAM (no Apple ID yet).** Guest Safari loads an
   HTTPS site with a valid cert (proves guest TLS + clock, G4); guest
   Terminal: `sudo nvram myvar=$(date)`, reboot, `nvram myvar` returns it
   (proves §3.6 on-guest). Pass both before touching identity.
3. **Guest HTTPS to Apple unauthenticated endpoints.** Guest curl/browser to
   Apple's time/portal/storefront-adjacent endpoints (no sign-in). Pass =
   TLS + HTTP succeed (isolates DNS/TLS/clock from identity).
4. **Stable identity (build G1 fix, then verify).** Derive serial+MLB+UUID
   deterministically from ECID; fill SrNm/WMac syscfg + DT slots every boot.
   Pass = guest `ioreg -l | grep IOPlatformSerialNumber` (and `system_profiler
   SPHardwareDataType`) show the *same* values across 3 cold boots, and the
   serial returns "unable to check coverage" at checkcoverage.apple.com
   (check **once**, rate limits). Also decide G2 here: record guest
   `networksetup -listallhardwareports` — is ECM `en0` and Built-In?
5. **Apple ID sign-in (password only, expect 2FA challenge).** Use an account
   *with* existing Apple hardware + 2FA on (Dortania), ideally a sacrificial
   one first. Pass = GSA completes password stage and presents 2FA prompt
   (trusted-device push to the real iPhone/Mac, or SMS fallback).
6. **2FA completes; session persists across reboot.** Enter code (from the
   *other* device), finish sign-in, reboot twice. Pass = still signed in,
   `system_profiler` Apple ID present, no re-challenge. Fail here ⇒ G3
   (SEP/NVRAM persistence) — inspect `take_unmodeled` lines in the boot log.
7. **★ App Store loads (culminating milestone).** Open App Store: front page
   (Today/Games/Apps) renders storefront content, signed-in avatar shows.
   Pass = catalog content + account page loads. Failures map per §6:
   blank ⇒ G2/G1; "cannot connect" ⇒ G4/DNS; sign-in loop ⇒ rung 6.
8. **App Store download starts and completes.** Install a small free app.
   Pass = download→install→launch. (Proves store validation + CDN TLS.)
9. **iCloud sync.** Enable iCloud Drive (test folder appears on iPhone),
   Photos (small library), Mail/Contacts/Calendars sync. Poll-tolerant;
   APNs not required to pass, only to be prompt.
10. **iCloud Keychain sync.** Enrol keychain escrow, add a test password on
    iPhone, confirm it on guest after reboot. Pass/fail here is the purest
    G3 (SEP) test — watch `take_unmodeled` during enrolment.
11. **(Optional) APNs-dependent freshness.** With host firewall allowing
    outbound 5223/443, confirm iMessage delivery/FaceTime wake and
    push-prompted sync latency improve (proves §2 in practice).
12. **Out of scope until guest radio exists (§5):** Handoff, Universal
    Clipboard, AirDrop, Continuity unlock approval *to* the guest, Personal
    Hotspot join. BT-dependent pairing *stack* health can be smoke-tested
    earlier via host-BT passthrough, but no Continuity feature passes
    without guest Wi-Fi/AWDL.

---

## 9. Risks and legal notes

- **Generated vs copied serials.** Dortania's model is *generated-valid*
  serials that were never issued (check-coverage "unable to check"), or
  second-best "Purchase Date not Validated" (collision risk if the real
  machine activates). **Never copy a real Mac's serial/MLB/ECID**: two
  machines claiming one identity breaks activation, Find My, and the real
  owner's services, and is the fastest route to blacklisting both. Stela's
  ECID-derivation plan (§3.4) must produce format-valid, lookup-unknown
  serials — validate the derivation against macserial's format/check-digit
  rules before any sign-in attempt.
- **Account risk is real and documented.** Dortania: repeated failures ⇒
  Customer Code error ⇒ must telephone Apple Support; brand-new Apple IDs
  with generated serials "almost certainly" fail; adding a payment method
  and purchase history improves standing (their words). Test sign-in only
  on a sacrificial account with existing Apple hardware, once identity +
  clock + en0 questions are answered, and stop after one failure to fix
  locally-diagnosable causes (rungs 1–4) before retrying.
- **Apple's terms.** macOS licensing restricts booting on non-Apple hardware;
  Stela itself is a research translation layer presenting as an M2 Mac mini
  (README). iCloud/App Store use additionally subjects the machine-identity
  behaviour above to Apple's server-side discretion — Apple may refuse,
  rate-limit, or blacklist at any time, with no appeal obligation beyond
  Support. Generated-identity sign-in should be treated as *interoperability
  research on a test account*, not a supported configuration.
- **Activation Lock caution.** Do not enrol Activation Lock / Find My with a
  generated identity on an account that matters: if the identity is later
  regenerated or the machine-state is lost, recovery runs through Apple
  Support proof-of-purchase flows a generated serial cannot satisfy.
- **Privacy of identity derivation.** ECID-derived serials must be one-way
  (HMAC with domain separation, as in `sep/keys.rs` UID/GID derivation): the
  serial must not reveal the ECID, and the derivation secret must live in the
  machine-state partition like SEP roots, never in logs
  (`stela-contracts/src/masked.rs` already masks serials/ECIDs in logs —
  keep it that way; guest-app summaries likewise exclude them,
  `guest/stela-app/Sources/StelaSystem/SetupSummary.swift:L17`).

---

## 10. Unknowns (could not verify from public primary sources)

1. **GSA server-side validation rules** — Apple publishes nothing; evidence is
   two open-source clients (JJTech0130/grandslam, PyDunk). Whether/how Anisette
   serial/device-id/clock are validated, and what Stela's guest values trigger,
   is unknown.
2. **Guest `apsd` APNs contract** — ports (5223 historical), keepalive/reconnect
   expectations, IPv6 requirements. Provider-side HTTP/2-over-TLS is documented
   at the developer.apple.com URL in §2 (body JS-rendered; details medium
   confidence). The current Apple Support ports KB could not be fetched
   (102772/HT202169/102773 now resolve to unrelated articles).
3. **Whether modern macOS still requires built-in `en0`** for the App Store
   (Dortania says fix en0 for Store trouble; version-specificity unknown).
   One on-guest `networksetup` check (rung 4) answers it for Stela's target
   macOS exactly.
4. **SEP service surface for iCloud Keychain enrolment** — which sepOS services
   guest macOS calls during escrow enrolment, and whether Stela's model covers
   them, is unknown until rung 10 with `take_unmodeled` logging watched.
5. **Whether installed macOS ever provisions a real serial** into Stela's
   NVRAM/syscfg on its own (real Macs read fused/NVRAM identity; Stela's
   syscfg has no modelled provider — `boot_bundle.rs:L692-L693`).
6. **App Attest / DeviceCheck relevance** — Apple publishes these for *apps*
   (https://developer.apple.com/documentation/devicecheck/establishing-your-app-attestation-environment,
   fetched title); no primary evidence they gate macOS Apple ID sign-in or
   the Mac App Store front page. Assumed irrelevant; flagged, not verified.
7. **Captive-portal probe endpoints/behaviour** in current macOS —
   `captive.apple.com` probe is deployment knowledge (inference), not fetched;
   irrelevant unless the host LAN is behind a portal.
8. **CloudKit** (https://developer.apple.com/documentation/cloudkit, fetched
   title) is the *developer* iCloud database API; the guest daemons' use of it
   for Drive/Photos sync internals is not publicly specified. No Stela action
   follows either way.

---

## 11. Post-research code findings (2026-12-07, G1 fix + G2/G4 investigation)

- **G1 implemented** (see `docs/superpowers/plans/2026-12-07-guest-machine-identity.md`):
  `stela-loader` derives `SrNm` (12-char serial, 32-symbol alphabet) and `WMac`
  (Apple OUI + derived tail) deterministically from the machine ECID in
  `resolve_placeholders` (`boot_bundle.rs: derived_syscfg_defaults`), only for
  keys the operator did not supply; `REVISION` 39 → 40. No MLB/UUID slots exist
  in loader DT handling (trail: zero hits), so those stay out of scope.
- **G2 (en0/built-in) — no blind fix applied.** Production guest networking is
  `Ecm::with_model(mac, Model::Ncm)` (`stela-soc/src/machine/usb.rs:
  attach_input`), a USB-CDC function behind a modelled hub on a Type-C port,
  with the host adapter's MAC (`GuestNetwork::open`,
  `stela-boot/src/engine/network.rs`). It is the guest's *only* network
  interface (no guest Wi-Fi/ethernet model exists; DT shaping hides unmodelled
  devices, `stela-loader/src/devices.rs:hide_unmodeled`), so BSD naming may
  already yield `en0` — but whether current macOS still hard-requires a
  *built-in* en0 for the Store (Dortania's rule, written for Intel
  Hackintoshes with a competing Wi-Fi en0) cannot be settled from code.
  Deciding it needs the rung-4 on-guest experiment (§8): record
  `networksetup -listallhardwareports` and the interface's `IOBuiltIn` on a
  real boot. Editing the DWC3/USB DT nodes blind would be guessing at kernel
  binding behaviour.
- **G4 (clock) — no bug found.** `read_rtc` (`stela-boot/src/system.rs`)
  converts UEFI time through `firmware_time::utc(…, UnspecifiedZone::RtcIsUtc)`:
  a specified TZ offset is applied, and only an *unspecified* zone falls back
  to assuming the RTC is UTC (correct for the common case where firmware
  stores UTC). Guest-side date correctness remains a rung-2 boot compare, not
  a code defect visible here.
- **Workspace verification on this Windows host** (after installing LLVM
  23.1.7 + Rust llvm-tools): `stela-loader` (367), `stela-cli` (323) and
  `stela-dev` boot-integration tests pass; format/Clippy lanes for the touched
  crates pass. Two pre-existing, unrelated blockers remain for
  `cargo xtask check` / `--all-features` workspace runs on Windows: (a) the
  GPU lane needs a real git clone's submodule pins (`third_party/linux`
  ACPICA sources for `stela-driver-base`'s build script) — this checkout has
  no `.git` by design; (b) `stela-compiler` test helpers import
  `execution`/`native` modules gated to macOS/Linux targets, which do not
  compile on a Windows host.

---

## Sources

**Apple (primary):**
- APNs connection (provider): https://developer.apple.com/documentation/usernotifications/setting-up-a-remote-notification-server/establishing-a-remote-connection-to-apns
- CloudKit: https://developer.apple.com/documentation/cloudkit
- App Attest environment: https://developer.apple.com/documentation/devicecheck/establishing-your-app-attestation-environment
- Two-factor authentication for Apple Account: https://support.apple.com/en-us/102660

**Dortania / OpenCore (primary for Hackintosh prior art, fetched from source repos):**
- Fixing iServices (serials/MLB/ROM/en0/NVRAM/customer-code): https://raw.githubusercontent.com/dortania/OpenCore-Post-Install/master/universal/iservices.md
- Emulated NVRAM verification: https://raw.githubusercontent.com/dortania/OpenCore-Post-Install/master/misc/nvram.md
- Guide index: https://dortania.github.io/OpenCore-Post-Install/

**GSA protocol (source-level, Apple publishes nothing):**
- JJTech0130/grandslam (`gsa.py` — GsService2, s2k SRP, trusted-device + SMS 2FA): https://github.com/JJTech0130/grandslam
- nythepegasus/PyDunk (maintained fork + Anisette): https://github.com/nythepegasus/PyDunk

**Stela code:** all `path:symbol` / `path:Lx-Ly` citations above, obtained via
`trail skeleton|grep|ask` from `C:\Stela-TEST` (no raw grep/fallback reads;
no `docs/` existed in the repo — this file creates `docs/research/`).
Guest app note: `guest/stela-app` surfaces no identity/sign-in state
(trail: `SetupSummary.swift:L17` explicitly excludes ECIDs/serials/keys).
Host-vs-guest network distinction: §4.2 vs §4.1/4.3.
