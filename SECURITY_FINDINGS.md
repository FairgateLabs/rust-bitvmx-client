# Security findings — rust-bitvmx-client (integration seams)

> **Handling.** This report and `tests/security_poc/` describe a working attack: driving the node
> API from an identity that is not L2 under the repo's `allow_all` configs. Keep both out of any
> public branch until the fixes land.

---

## 1. Scope

| Item | Value |
|---|---|
| Repository | `rust-bitvmx-client` (crate `bitvmx-client` 0.8.11) |
| Commit | `90caf91a` (`dev`) |
| Build | Every BitVMX repository at its `dev` head, linked through the workspace `paths` overrides: key-manager `deebc9a`, protocol-builder `74a3dc3`, storage-backend `979a888`, broker `7f34c6d` |
| Date | 2026-12-04 |

The subject is the client and the seams where it calls the other crates. Findings internal to
key-manager, protocol-builder and storage-backend live in each crate's own `SECURITY_FINDINGS.md`;
this report cites them as `<crate> SEC-NN`.

**Security assumption.** L2 is trusted. It authenticates to the broker as `components.l2`, and a
request from L2 is assumed to be correct: L2 misusing the API is out of scope. Findings that involve
the API are about identities other than L2 reaching it.

---

## 2. Summary

| ID | Severity | Title | Related findings in other crates |
|---|---|---|---|
| SEC-01 | Medium | One-time-signature state can be rolled back by restoring an older keystore | key-manager SEC-02; storage SEC-03, SEC-07 |
| SEC-02 | Medium | A failed `Backup` has already destroyed the last good backup | storage SEC-04, SEC-09 |
| SEC-03 | Low | The client does not check that an API caller is L2; only the broker allow list enforces it | key-manager SEC-03, SEC-05, SEC-09, SEC-14; builder SEC-18; storage SEC-09 |
| SEC-04 | Low | Keystore encryption is switched off by omitting one YAML field | key-manager SEC-01; storage SEC-02, SEC-10 |
| SEC-05 | Low | Participant key in nonce and signature messages is self-declared | key-manager SEC-10 |
| SEC-06 | Low | `MessageQueue` has no per-peer bound | — |
| SEC-07 | Low | Broker CA private key is a source constant | — |
| SEC-08 | Low | `.cargo/audit.toml` suppresses RUSTSEC-2023-0071 with a false rationale | key-manager SEC-05 |
| SEC-09 | Info | Comms signatures bind no recipient and no freshness | — |

Totals: Critical 0, High 0, Medium 2, Low 6, Info 1.

---

## 3. Findings

### SEC-01 — Medium — One-time-signature state can be rolled back by restoring an older keystore

| | |
|---|---|
| Severity | Medium |
| Status | CONFIRMED (key-manager `poc_sec_02_*`; storage `poc_sec_03_*`, `poc_sec_07_*`) |
| Location | key-manager keystore in `keys.db` (client: `src/bitvmx.rs:182`) |

**Description.** The record of which WOTS and Lamport one-time indices have signed, and the MuSig2
nonce state, live in `keys.db`:
- stored values have no freshness and no AAD (key-manager SEC-02, storage SEC-07), so an older copy of
  the file is accepted as current;
- `change_password` keeps the old DEK (storage SEC-03), so an old copy of the file stays decryptable.

Every write, including transaction commits, is fsynced by default (storage `sync_writes`), so a power
cut does not lose a usage record. The client's `Backup` covers only the main store, so a keystore
rollback comes from restoring a snapshot or an older copy of `keys.db`.

**Attack scenario.** The node WOTS-signs value `A` at index 7, and `keys.db` records that index 7
signed `A`. The signature goes on-chain, and `storage.db` records that the program advanced. Later
`keys.db` is restored from a snapshot taken before that signature (a VM or volume snapshot, or an
operator copy), while `storage.db` is left as it is. A later value `B` reaches the same step, and the
node signs `B` at index 7. Two different signatures under one WOTS key allow forgery.

**PoC.** Sibling PoCs only (see Status).

**Fix.** Anti-rollback epoch stored outside `keys.db` (key-manager); DEK rotation on password change
(storage). Operationally, keystores should not be restored or snapshotted on operator hosts until the
fix lands.

---

### SEC-02 — Medium — A failed `Backup` has already destroyed the last good backup

| | |
|---|---|
| Severity | Medium |
| Status | CONFIRMED (storage `poc_sec_04_*`) |
| Location | `src/bitvmx/api.rs:1131-1132` → storage `src/storage.rs:299-360` |

**Description.** The client forwards `Backup(path, dek_path, password)` to `Storage::backup`, which
calls `File::create` on both paths (`storage.rs:311-312`) **before reading anything**, truncating the
previous backup and DEK file. A read error makes the call fail (`storage.rs:328-329`) and the client
replies `BackupResult(id, false, …)`, but by then the previous backup is already gone (storage SEC-04).
Files are created 0644 (storage SEC-09).

**Attack scenario.** No attacker is needed. The main DB develops a read error, and the routine backup
runs to the usual path. The last good backup is truncated first, then the new one fails at the error.
L2 learns the backup failed, but there is no good backup left to restore from.

**PoC.** Storage `poc_sec_04_*`. No client-level PoC.

**Fix (storage).** Write to a temporary file, fsync, then rename over the target, so the previous
backup is replaced only by a complete one.

---

### SEC-03 — Low — The client does not check that an API caller is L2

| | |
|---|---|
| Severity | Low (defence in depth; High or Critical for a deployment that keeps `allow_all`, see below) |
| Status | CONFIRMED (PoC) |
| Location | `src/bitvmx/job_handler.rs:330-346` (`process_api_messages`), `src/bitvmx/api.rs:954` (`handle_api_message`) |

**Description.** The API is meant for L2 only, and L2 is trusted. The client does not enforce that
itself. `process_api_messages` routes the job dispatcher identities to their own handlers and sends
**every other identity** to `handle_api_message`, which serves every variant and uses `from` only as
the reply address. Apart from `DiscardDispatcherJob`, it never compares `from` with
`components.l2`, although that value is in the config (`config/op_1.yaml:37-38`). The only thing that
keeps non-L2 identities out is the **broker** allow list (`config/op_1.yaml:29`), and the repo's
configs ship it as `allow_all` (`config/broker_allow_list.yaml`). (`AddToAllowList` / `SetAllowAll`
change a different list, the comms allow list.)

With a production broker allow list that names only the real components, no identity other than L2
reaches `handle_api_message`, and there is no attack path. The finding is that the trust assumption
rests on one config file instead of being checked in code.

**What an identity treated as L2 can do.** Everything L2 can: `SignMessage` over any 32 bytes with any
node key (key-manager SEC-14), `GetKeyPair` (a participant private key, key-manager SEC-03),
`SendFunds`, `Decrypt` (key-manager SEC-05, SEC-09), `Backup` at chosen paths (storage SEC-09),
`SetVar` on any variable, including the comms trust store `feedfeed…/operator_verification_key_<peer>`,
`AddToAllowList`, `Shutdown`, and `GetHashedMessage` with bad indices, which panics (builder SEC-18).

**Attack scenario.** Only for a deployment that keeps `allow_all`. With the repo's configs the broker
binds to `127.0.0.1` (`config/op_1.yaml:32`), so any local process with a fresh key is treated as L2.
If the broker is also reachable from outside (`docker-compose.yml:39` publishes `${BROKER_PORT}`),
anyone who reaches the port is.

**PoC.** `tests/security_poc/main.rs::poc_sec_03_unauthenticated_api_signing_oracle_and_key_injection`.
It uses a fresh identity, asserted not to be `components.l2`, under the repo's `allow_all` configs, and
fails:
```
SEC-03: node key 0255355c…0116 signed attacker digest; recovers to node key: true
SEC-03: node now verifies messages from op_2 (b5d60c8b…5c75) with the attacker's RSA key: true
```

**Fix.** In `process_api_messages`, send only `components.l2` to `handle_api_message`; log and drop
every other identity before deserializing. Production broker allow lists name identities explicitly.

---

### SEC-04 — Low — Keystore encryption is switched off by omitting one YAML field

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED (key-manager `poc_sec_01_*`) |
| Location | `src/bitvmx.rs:182` (`create_key_manager_from_config(&config.key_manager, &config.key_storage)`); `src/config.rs:102` |

**Description.** `key_storage.password` is `Option`. When it is absent, storage-backend stores every
value in cleartext without an error or warning (key-manager SEC-01). That covers the BIP-32 seed, the
mnemonic, the OTS seeds and WIF keys. Unencrypted stores are a deliberate option (the main `storage.db`
runs without a password in every config), so the issue is that the choice is made **by omission**:
- `#[serde(deny_unknown_fields)]` is set on the client's root `Config` (`config.rs:102`) but not on
  storage-backend's `StorageConfig`. A typo such as `pasword:` under `key_storage` parses cleanly as
  `password: None`.
- The client passes the config straight through and never checks it.

Every config in the repo sets the password.

Opening an **existing** encrypted `keys.db` without a password does not reach storage SEC-02's
plaintext-write path: `KeyManager::new` (key-manager `src/key_manager.rs:136`) loads the mnemonic
first, the read fails on the ciphertext, and the node refuses to start.

**Attack scenario.** A production YAML omits or misspells `password` under `key_storage`. The node
starts normally and writes every private key in cleartext. Anyone with read access to the file takes
them.

**PoC.** Key-manager `poc_sec_01_*`. No client-level PoC.

**Fix (client).** `warn!` at startup when `key_storage.password` is `None`, and refuse to start without
it unless the network is regtest. Optionally make the choice explicit (`encrypted: false`). Storage:
add `deny_unknown_fields` to `StorageConfig`; storage SEC-02 and SEC-10 together.

---

### SEC-05 — Low — Participant key in nonce and signature messages is self-declared

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED (reading) |
| Location | `src/program/setup/steps/mod.rs:58-95` (`collect_other_participants`); used by `nonces_step.rs:187-208` and `signatures_step.rs` |

**Description.** The `participant_pub_key` carried in a peer's nonce or partial-signature message is
not compared with the key that sender declared in the keys step. Duplicate keys are rejected, but the
key is not bound to the sender.

**Attack scenario.** A participant sends nonces under another participant's key. Aggregation fails and
the setup aborts. Any n-of-n co-signer can already abort, so the impact is limited to that
(key-manager SEC-10).

**PoC.** None.

**Fix.** Client: require `participant_pub_key == keys[sender_idx]`. Key-manager: membership check in
`aggregate_nonces` (key-manager SEC-10).

---

### SEC-06 — Low — `MessageQueue` has no per-peer bound

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED (reading) |
| Location | `src/message_queue.rs:123-195`; `src/bitvmx/peer_messages.rs:230-233` |

**Description.** The queue has no size or per-peer limit, and every push rewrites the whole id list.
A message for a `program_id` the node does
not know is deferred as `ProgramNotInstalled` before any sender check, so with the comms allow list at
`allow_all` (`config/comms_allow_list.yaml`) an outsider can enqueue messages for random
`program_id`s. Entries are de-duplicated and dropped once their retries are exhausted.

**Attack scenario.** A peer floods messages for unknown programs. Each push rewrites a growing id
list, and each message waits in the queue until its retries expire.

**PoC.** None.

**Fix.** Cap per peer and per program. Drop unknown `program_id`s from identities that are not known
peers without queueing them.

---

### SEC-07 — Low — Broker CA private key is a source constant

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED (reading) |
| Location | `rust-bitvmx-broker/src/settings.rs:33` (`CA_KEY`), `src/rpc/tls_helper.rs:51, 100` |

**Description.** The broker's certificate CA private key is a constant in the source, so anyone can
mint a CA-valid certificate. Chain validation therefore adds nothing; only the fingerprint allow list
authenticates.

**Attack scenario.** With `allow_all`, any host mints a valid certificate and connects to the broker
or comms port (feeds SEC-03, SEC-06).

**PoC.** None.

**Fix (broker).** Stop relying on a published CA key, or document that only the fingerprint list
authenticates.

---

### SEC-08 — Low — `.cargo/audit.toml` suppresses RUSTSEC-2023-0071 with a false rationale

| | |
|---|---|
| Severity | Low |
| Status | CONFIRMED (reading) |
| Location | `.cargo/audit.toml`; `Cargo.toml:24` |

**Description.** The suppression of RUSTSEC-2023-0071 (`rsa`, Marvin timing attack) says `rsa` is
"pulled in transitively via `bitvmx-broker`". It is a direct dependency (`Cargo.toml:24`, used in
`src/helper.rs`, `src/comms_helper.rs`, `src/signature_verifier.rs` and `src/bitvmx/api.rs`), and
`Decrypt` exposes RSA decryption on the node API.

**Attack scenario.** The suppression hides a reachable advisory from `cargo audit` in CI.

**PoC.** None.

**Fix.** Correct the rationale and re-evaluate the suppression together with key-manager SEC-05 and
SEC-09.

---

### SEC-09 — Info — Comms signatures bind no recipient and no freshness

| | |
|---|---|
| Severity | Info |
| Status | CONFIRMED (reading) |
| Location | `src/comms_helper.rs:63-87` (`construct_message`); `src/signature_verifier.rs:182` |

**Description.** Comms messages are signed over `program|ver|type|json|ts`. No recipient, step or
sequence number is bound, and `ts` is only used to rebuild the signed bytes, never checked. The sender
is the TLS peer or a verified original relayed by the leader, and duplicates are consumed as
`NoOp(ContributionAlreadyAccepted)`, so replays have no practical effect today. This is hardening.

**Attack scenario.** A future message handler that is not idempotent would accept a replayed signed
message from an earlier step or program session.

**PoC.** None.

**Fix.** Bind the recipient hash, the step and a per-sender counter into the signed bytes.

---

## 4. PoC tests

`tests/security_poc/main.rs` holds one `#[ignore]` test, `poc_sec_03_*`, that asserts the secure
behaviour, so it fails while the finding is present. It needs a regtest `bitcoind` matching
`config/op_1.yaml` (no Docker) and runs from the workspace with
`cargo test --release --test security_poc -- --ignored --test-threads=1 --nocapture`.
