# HPKE Envelope — crypto-lab

[![GitHub Pages](https://img.shields.io/badge/demo-live-brightgreen)](https://systemslibrarian.github.io/crypto-lab-hpke-envelope/)

Real HPKE (RFC 9180) with every stage exposed and clickable — plus an executable recipient-key KCI attack, a bounded identity-bound Sign-then-Encrypt comparison, and a student-written Python Challenge that constructs the KCI forgery through the real primitives.

## What It Is

**HPKE — Hybrid Public Key Encryption (RFC 9180) — is not a primitive.** It is three primitives plus a key schedule that binds them to a context: **DHKEM(X25519, HKDF-SHA256)** produces a fresh shared secret from the recipient's public key, **HKDF-SHA256** schedules that secret into AEAD keys bound to the mode byte, `psk_id`, and `info` string, and **AES-128-GCM or ChaCha20-Poly1305** seals the message. Changing `info` or the mode changes the key-schedule binding and derived key. AAD is authenticated by the AEAD: changing it changes the tag and acceptance, not the derived key. All four modes (Base / PSK / Auth / AuthPSK) are implemented, with the §5.1 KeySchedule hand-rolled so every intermediate is visible.

The X25519 and HKDF operations come from `@noble/curves` and `@noble/hashes`, pinned at `^2.4.0`. Their audits are older than that pin — curves records "at version 2.3.0, in Aug 2026, by [Trail of Bits]" (scope "everything"), hashes "at version 1.0.0, in Jan 2022, independently, by [Cure53]", and ciphers "at version 1.0.0, in Sep 2024, independently, by [cure53]" — so no audit covers the versions shipped here, and the RFC 9180 Appendix A vectors are what this lab actually checks; AES-128-GCM runs on the browser's WebCrypto and ChaCha20-Poly1305 on `@noble/ciphers` (WebCrypto has no ChaCha). Everything HPKE adds *around* those primitives — DeriveKeyPair, Encap/Decap/AuthEncap/AuthDecap, the labeled KDF framing, the KeySchedule, the `base_nonce XOR seq` context — is implemented in this repo and verified against the RFC 9180 Appendix A test vectors.

**Not production crypto.** This is a teaching demo: no side-channel hardening claims, no key management, and no protocol on top. All key material is generated per session and lives only in this tab's memory.

## Exhibits

1. **The pipeline** — recipient `pkR` → [KEM: Encaps] → `shared_secret` → [KDF: KeySchedule] → `key`+`base_nonce`+`exporter_secret` → [AEAD: Seal] → `ct`, drawn as three linked stages. Every stage is a real computation; expanding a stage shows every intermediate byte it computed, and each stage links out to the sibling lab that teaches that primitive alone.
2. **Four modes, one key schedule** — switch Base / PSK / Auth / AuthPSK and watch the `key_schedule_context` change byte-for-byte (highlighted), with the exact §9.1 statement of what each mode proves and its exact limit.
3. **The nonce is a counter** — a per-Seal table of `nonce = base_nonce XOR I2OSP(seq, 12)`, the changed bytes highlighted.
4. **Break the binding yourself** — sender and receiver each hold their own `info`, AAD, and mode. Edit one side and deliver: the real AEAD rejects. The panel renders **two independent indicators** — the cryptographic result and the security verdict — because "AEAD: rejected ✗" beside "Verdict: binding held ✓" is the lesson. A replay button delivers the same valid ciphertext to a fresh context: "AEAD: valid ✓" beside "Verdict: ALARM ⚠" (RFC 9180 §9.7.3).
5. **Sender evidence under compromise** — execute RFC 9180 Auth's §9.1.1 recipient-key KCI forgery, then compare it with an An–Dodis–Rabin-style multi-user Sign-then-Encrypt teaching profile built from Base HPKE and strict Ed25519. The run binds Sara, Ravi, the application context and the message; rejects outsider tampering, changed recipient-authored content and surreptitious forwarding; demonstrates sender-key compromise and replay; and exports public signature evidence that must be checked against Sara's separately pinned key.
6. **The spec's own non-goals** — the six §9.7 items (ordering/loss, downgrade, replay, forward secrecy, bad ephemeral randomness, plaintext length), each stated per the RFC and linked to the lab where it becomes the headline.
7. **Post-quantum HPKE (named, not built)** — ML-KEM-768 + X25519 as an HPKE KEM (draft-ietf-hpke-pq, shipped in Go's `crypto/hpke`): the composition absorbed PQ by swapping one stage.

## When to Use It

- Use HPKE when you need to encrypt a message (or stream) to a public key with a modern, analyzed construction — it is the envelope inside TLS Encrypted Client Hello, Oblivious HTTP, and MLS.
- Use PSK/Auth/AuthPSK modes when you need sender authentication — and read §9.1 for exactly what each proves.
- Use the signcryption comparison to study insider-security and transferable-signature boundaries, not as a wire format to deploy.
- **Do NOT use** HPKE Base mode where forward secrecy against recipient-key compromise matters (it has none, in any mode — §9.7.4), where replay or downgrade must be prevented (it doesn't — §9.7.2/§9.7.3), or with a low-entropy PSK (§9.5). And do not use this repo's implementation for anything but learning.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-hpke-envelope](https://systemslibrarian.github.io/crypto-lab-hpke-envelope/)**

Seal real messages under any mode and AEAD, expand every stage's intermediates, watch the key schedule change byte-for-byte as you flip modes, and break the context binding against the real verifier.

## What Can Go Wrong

- **Context mismatch** — disagreement in `info` or mode changes the derived key; disagreement in AAD leaves the key unchanged but fails tag verification. In either case the AEAD rejects. That rejection is the design working (try it in exhibit 4).
- **Key-compromise impersonation (§9.1.1)** — the RFC's DHKEM variants are KCI-vulnerable: with the recipient's `skR`, an attacker can forge messages that Auth mode accepts as the sender's; in AuthPSK it takes the PSK and `skR` together. Exhibit 5 computes the Auth forgery using `skR` and public `pkS`, without `skS`.
- **Replay / reordering / loss** — outside one context's in-order sequence, HPKE provides no replay protection, and a lost message kills the context (§9.7.1, §9.7.3).
- **Bad ephemeral randomness (§9.7.5)** — degraded encapsulation randomness can cost Base mode its confidentiality entirely and can reuse key-nonce pairs, under which these AEADs fail.
- **Sequence overflow** — `seq` is bounded by the 12-byte nonce space; this implementation throws `MessageLimitError` rather than wrapping.

## Python Challenge: forge Auth after recipient compromise

The recipient's private key `skR` has leaked; the sender's private key `skS` has not. The student writes `forge(oracle) -> tuple[bytes, bytes]` in Python and returns `(enc, ciphertext)`, an Auth-mode pair that the recipient must accept as a message from the sender. Every game draws new sender and recipient X25519 keys, `info`, AAD, plaintext and 32 random bytes for the attacker's one-time key. `oracle.info()` gives `skR`, the public keys `pkR` and `pkS`, the RFC 9180 suite identifiers and the message values; it never gives `skS`.

Each other oracle method does one HPKE step with this lab's own code. A game allows one `info` call and exactly 11 counted calls: `derive_public` once, X25519 `dh` twice, `labeled_extract` four times, `labeled_expand` three times and `aead_seal` (AES-128-GCM) once. A win needs all of this: the lab's own `SetupAuthR` and `Open` accept the pair under `pkS`, the opened message is the chosen plaintext, the returned pair is what the student's `derive_public` and `aead_seal` calls returned, and the call plan is exact. A wrong argument, a call too many, an error or a game longer than 4 seconds ends the batch and is never a win.

The worked solution (the attack of RFC 9180 §9.1.1) wins every game. A program that seals with a guessed key passes the 16-byte tag check with probability about `2^-128`.

The take-home kit (`python/`, Python 3.10 or newer with `cryptography==46.0.3`) plays the same game with its own HPKE code and runs the student's program in a separate Python process that sees only the oracle methods. The page's tests and the kit's tests read the same two files: the RFC 9180 Appendix A.1 Auth-mode vector (`python/fixtures/auth-kci.json`) and a list of calls and answers with the output or the exact refusal that each must get (`python/fixtures/decisions.json`). Self-hosted Pyodide is loaded only after Run.

## Context API concurrency

`HpkeContext.seal()` and `open()` serialize operations on each context in invocation order. Each operation reads the current sequence only when it starts, then advances it after successful AEAD processing (RFC 9180 §5.2). A failed operation leaves the sequence unchanged and does not prevent later queued operations from running. Concurrent opens must be submitted in the sender's message order; queuing does not reorder ciphertexts or add replay protection. Do not modify `seq`, key material, or input buffers while operations are pending; the public sequence field remains available for the teaching panels and vector tests.

## Signcryption profile and evidence boundary

Exhibit 5 instantiates the generic multi-user Sign-then-Encrypt construction analyzed by [An, Dodis and Rabin](https://eprint.iacr.org/2002/046) with RFC 9180 Base HPKE and [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) Ed25519. It uses independent X25519 and Ed25519 key pairs. A versioned, length-framed, domain-separated transcript signs the sender identity, intended recipient identity, application context and message; the HPKE `info` and AAD separately bind the same outer identities and context. Identities resolve to pinned keys outside the packet: a disclosed key is never trusted merely because the evidence carries it. Version 1 fixes DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM and strict Ed25519 rather than negotiating a suite.

This is a bounded teaching profile, not a standardized signcryption wire format and not a claim that the paper's proof transfers automatically to this implementation. Recipient-key compromise exposes ciphertexts to that recipient but does not create a new valid sender signature while the Ed25519 key remains safe. Sender signing-key compromise permits new signed forgeries but, by itself, does not open recorded Base-HPKE ciphertexts to an uncompromised recipient. Compromise of both loses both properties. The implementation quarantines decrypted bytes until the strict signature and all identity/context bindings pass.

Transferable evidence is deliberately narrow. A third party can verify that the separately pinned Ed25519 key signed the exact disclosed sender, recipient, context and message. That does not prove who created the HPKE ciphertext, whether it was transmitted or received, when it was signed, human intent, or legal non-repudiation. A recipient can re-encrypt an unchanged valid signed payload, and this profile has no message identifier or replay cache: delivering the same packet twice succeeds cryptographically and requires application replay state.

Standards status checked 2026-11-15: RFC 9180 is the implemented 2022 Informational baseline. Its successor, the [HPKE working-group Internet-Draft](https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/) (draft-ietf-hpke-hpke-06, 28 October 2026), is no longer work in progress: it has been approved for publication as a Proposed Standard and is in the RFC Editor queue (RFC Editor state "Awaiting Reference Checker, formatting"), and it will obsolete RFC 9180 when published; no RFC number has been assigned yet. It removes the Auth and AuthPSK modes (its Appendix A), reserving mode bytes 0x02 and 0x03 for the RFC 9180 definitions and stating that it does not deprecate them, so the Auth exhibits here remain RFC 9180 material. Until the RFC is published it is not treated here as the replacement standard.

## Real-World Usage

TLS Encrypted Client Hello ([RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html), Standards Track, March 2026), with DNS Service Binding bootstrap in [RFC 9848](https://www.rfc-editor.org/info/rfc9848/), Oblivious HTTP (RFC 9458) and Oblivious DoH, MLS (RFC 9420) welcome messages, Apple iCloud Private Relay / key recovery, and Go 1.26's `crypto/hpke`. This lab implements RFC 9180 HPKE, not the full ECH or DNS bootstrap protocol; see [Blind Hello](https://systemslibrarian.github.io/crypto-lab-blind-hello/) for the ECH lesson. Post-quantum: draft-ietf-hpke-pq registers ML-KEM and hybrid X25519+ML-KEM-768 KEM code points.

## How to Run Locally

```bash
npm install
npm run dev        # Vite dev server
npm test           # Vitest + native Python Challenge kit
npm run test:mutations # 19 S01 + 34 Challenge mutations, each from a passing baseline
npm run build      # typecheck + production build
npm run test:a11y  # Playwright: claims, Challenge lifecycle and axe/reflow gates
```

## Build & Verify

- The Vitest suite includes 173 known-answer tests from the official RFC 9180 Appendix A vectors (`src/hpke/vectors/rfc9180.json`, trimmed from the CFRG `test-vectors.json`): A.1 and A.2 suites × all four modes — DeriveKeyPair, Encap/Decap, every KeySchedule intermediate, Seal/Open at `seq ∈ {0, 1, 2, 255, 256}`, and secret export.
- The remaining tests cover fresh-key round-trips (all modes × both AEADs), the context-binding matrix, concurrent Seal/Open ordering and failure recovery, fail-closed HPKE edge cases, 19 S01 construction tests and 16 Challenge tests (the call plan and win rule, each way to lose, budget boundaries, fresh randomness, every case of `decisions.json`, the panel text and the kit's limits). The Challenge fixture independently reproduces Appendix A.1 through the compromised-recipient path; 18 native Python tests (rules, refusals, isolation from the student's program, time limit) and three fresh CLI trials exercise the take-home kit.
- **41 Playwright tests drive the built page in a real browser** (`e2e/claims.spec.ts`, the accessibility drive and `e2e/challenge.spec.ts`) and assert what it claims. The 12 Challenge tests cover the exact shared panel contract, both legacy anchors, 10/10 fresh KCI forgeries, a 0/10 result for an all-zero ciphertext, for the solution without the sender's public key and for the starter, fresh reruns, schema/budget failures, exceptions, wrong result types, a terminated infinite loop, fail-closed runtime loading, share-fragment safety and axe/reflow at desktop, 380px and 320px.
- **53 source mutations** run only after unmodified focused-test baselines pass. The retained 19 S01 mutations cover the identity-bound Sign-then-Encrypt construction. The 34 Challenge mutations cover budgets and call counts, authoritative Auth recipient mode and pkS, exact plaintext, returned oracle outputs, the full plan, result lengths, suite identifiers, key disclosure, student-selected AAD, fresh randomness and the refusal rules that the page shares with the kit. Every mutation must change the production artifact, fail its named owning test and restore the exact source and artifact.
- **Accessibility is gated in CI**: the same `npm run test:a11y` run scans the production build with axe-core for WCAG 2.1 A/AA in the shipped dark theme at desktop and 380px widths — after driving the live demo so the dynamic result regions (including compromise alarms) are scanned — and the Pages deploy runs only if the whole browser gate passes.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **HPKE specification.** Richard Barnes et al., “Hybrid Public Key Encryption,” RFC 9180, February 2022. [doi:10.17487/RFC9180](https://doi.org/10.17487/RFC9180). Defines the implemented DHKEM, labeled key schedule, four RFC 9180 modes, nonce sequence and the §9.1.1 recipient-key KCI boundary. The Challenge executes RFC 9180 §9.1.1: compromised skR lets an attacker construct a ciphertext accepted as Auth mode for public pkS without learning skS.
- **Diffie–Hellman hybrid encryption (DHIES).** Michel Abdalla, Mihir Bellare and Phillip Rogaway, “The Oracle Diffie-Hellman Assumptions and an Analysis of DHIES,” CT-RSA 2001, pp. 143–158. [doi:10.1007/3-540-45353-9_12](https://doi.org/10.1007/3-540-45353-9_12). Analyzes DHIES, which encrypts to a Diffie–Hellman public key by hashing an ephemeral shared secret into keys for a symmetric cipher and a MAC, and proves it secure against chosen-ciphertext attack under the oracle Diffie–Hellman assumptions the paper introduces: the same ephemeral-DH, key-derivation and symmetric-encryption pattern that exhibit 1 runs as DHKEM, HKDF and an AEAD.
- **Formal analysis of HPKE.** Joël Alwen et al., “Analysing the HPKE Standard,” EUROCRYPT 2021, pp. 87–116. [doi:10.1007/978-3-030-77870-5_4](https://doi.org/10.1007/978-3-030-77870-5_4). Supplies the formal-analysis boundary behind the composition claims without turning this classroom implementation into a production assurance claim.
- **PSK and AuthPSK modes.** Joël Alwen et al., “The Pre-Shared Key Modes of HPKE,” ASIACRYPT 2023, pp. 329–360. [doi:10.1007/978-981-99-8736-8_11](https://doi.org/10.1007/978-981-99-8736-8_11). Separately analyzes the PSK and AuthPSK modes rather than treating their guarantees as an automatic corollary of Base or Auth.
- **One-message, export and compromise analysis.** Benjamin Lipp, “An Analysis of Hybrid Public Key Encryption,” IACR ePrint 2020/243. [IACR ePrint 2020/243](https://eprint.iacr.org/2020/243). Covers one-message security, export and compromise cases used to scope the page’s sender/recipient compromise statements.
- **Key-compromise impersonation.** Simon Blake-Wilson, Don Johnson and Alfred Menezes, “Key Agreement Protocols and Their Security Analysis: Extended Abstract,” Cryptography and Coding (IMA 1997), pp. 30–45. [doi:10.1007/bfb0024447](https://doi.org/10.1007/bfb0024447). Security proofs, in the random oracle model, for authenticated key agreement protocols with and without key confirmation; RFC 9180 §9.1.1 cites this paper for key-compromise impersonation, the weakness that lets whoever holds the recipient’s skR make a ciphertext that Auth mode accepts as the sender’s, which exhibit 5 and the Challenge construct.
- **Joint signature and encryption.** Jee Hea An, Yevgeniy Dodis and Tal Rabin, “On the Security of Joint Signature and Encryption,” EUROCRYPT 2002, pp. 83–107. [doi:10.1007/3-540-46035-7_6](https://doi.org/10.1007/3-540-46035-7_6). Provides the generic joint signature-and-encryption model; the page explicitly does not claim its proof transfers automatically to this bounded profile.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Blind Hello](https://systemslibrarian.github.io/crypto-lab-blind-hello/)
- [Blind Relay](https://systemslibrarian.github.io/crypto-lab-blind-relay/)
- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)
- [KDF Chain](https://systemslibrarian.github.io/crypto-lab-kdf-chain/)
- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)
- [Nonce Collision](https://systemslibrarian.github.io/crypto-lab-nonce-collision/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
