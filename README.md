# TAPU — Sacred data. Safe passage.

A single-file demo of a community-governed protocol for protecting biometric data collected
from disaster-displaced Pacific communities. Built for the Humanitarian Engineering Hackathon,
University of Sydney, by **Team O for 4** — Atharva Aher, Mokshithh Kethari, Suman Thapa Chhetri.

In many Pacific cultures, *tapu* marks what is sacred and restricted — touched only with
permission, by the right hands, for the right purpose. This project treats biometric data
the same way.

## Try it

Open `index.html` in a browser. No build, no server, no dependencies — everything runs
locally and nothing leaves the page.

1. **Intake tab** — register someone at Tier 0 (nothing recorded), Tier 1 (name & village),
   or Tier 2 (opt-in "biometric", gated behind a talanoa consent checklist).
2. **Registry tab** — on first run a key ceremony splits the registry's private key into
   three Shamir shares (community council / aid agency / national disaster office).
   Copy them: they are shown once and never stored.
3. Paste any **2 of 3** shares to open the vault and read records. Try opening it with one —
   you can't. That's the point.
4. Hit **time-travel +30 days** a few times and watch records shred themselves.

## The four rules that spell TAPU

| Rule | Enforced by |
|---|---|
| **T**iered consent — aid is never gated on a scan | UI flow: Tier 0 records nothing; Tier 2 requires a completed talanoa checklist |
| **A**nonymised templates — no photo vault | Raw scan → salted SHA-256 template in-browser; raw input discarded immediately; revoke = re-salt |
| **P**artitioned keys — no single actor reads the registry | Records hybrid-sealed (AES-GCM + RSA-OAEP public key); private key Shamir-split 2-of-3, never persisted |
| **U**se-by date — data dies when the disaster ends | Expiry lives in plaintext metadata, so the sweep deletes ciphertexts even while the vault is locked |

The interesting property: **intake devices can write but never read.** They hold only the
public key. Reading requires two of the three share-holders to physically show up —
data sovereignty enforced by mathematics, not by policy documents.

## What this is not

A demo, not a product. No real biometrics are captured (a text field stands in for the scan);
storage is `localStorage`; the Shamir implementation is a minimal 2-of-3 over GF(256) written
for clarity, not audited for production. A real deployment would run on offline, solar-powered
rugged tablets with hardware-bound keys and store-and-forward sync.

## License

MIT
