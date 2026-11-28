# Security Analysis: Secure UAV Command and Control System

This document describes the threat model, security properties, attack resistance and known limitations of the protocol implemented in this project.

---

## Threat Model

The analysis assumes a network-level attacker who can:

- Observe all traffic between the MCC and the drones
- Capture and replay previously observed messages
- Modify messages in transit (man-in-the-middle)
- Attempt connections using fabricated or unknown identities

The attacker does not have access to the private keys of legitimate parties. The MCC is assumed to be a trusted root of trust that generates and distributes cryptographic parameters.

Out of scope: compromise of the MCC host, physical capture of a drone, side-channel attacks on the endpoints, and network-level denial of service.

---

## Security Goals

| Goal | Mechanism |
|---|---|
| Mutual authentication | ElGamal signatures verified against registered public keys |
| Freshness and replay resistance | Timestamps (300-second window) and 256-bit nonces |
| Session key secrecy and uniqueness | Key derived from a secret K plus both parties' nonces and timestamps |
| Key confirmation | HMAC-SHA256 tag keyed with the session key |
| Confidential group commands | AES-256-CBC under a derived group key |
| Integrity of commands | HMAC-SHA256 over opcode, IV and ciphertext (encrypt-then-MAC) |
| Downgrade resistance | Minimum 2048-bit security level and prime length consistency check |

---

## Freshness Guarantees

### Timestamps

Every protocol message includes a timestamp validated within a 300-second tolerance window.

| Phase | Timestamp | Validated By |
|-------|-----------|--------------|
| Phase 0 | TS_0 (parameter initialization) | Drone |
| Phase 1A | TS_i (drone authentication) | MCC |
| Phase 1B | TS_MCC (MCC response) | Drone |
| Phase 2 | TS_final (session confirmation) | MCC (via HMAC) |

Timestamps are included in signed data, so they cannot be altered without invalidating the signature. Messages outside the tolerance window are rejected.

### Nonces

256-bit random nonces are generated with `secrets.token_bytes(32)`:

- Phase 1A: the drone generates RN_i
- Phase 1B: the MCC generates RN_MCC

Both nonces feed the session key derivation, binding each session to random values chosen independently by each party. With 2^256 possible values, the collision probability is negligible.

### Replay Attack Detection

If an attacker replays a captured Phase 1A message after the tolerance window, the MCC rejects it because the timestamp difference exceeds 300 seconds. Within the window, the session key still depends on the MCC's fresh nonce (RN_MCC), which differs for every connection attempt, so a replayed request cannot produce a usable session key.

---

## Mutual Authentication

### Drone to MCC (Phase 1A)

The drone proves its identity by:

1. Signing (TS_i || RN_i || ID_Di || ciphertext) with its private key
2. Encrypting the shared secret K under the MCC public key

The MCC verifies the signature using the drone's public key from its authorized drone registry. If the drone ID is not registered, or the signature does not verify, the connection is rejected.

### MCC to Drone (Phase 1B)

The MCC proves its identity by:

1. Decrypting K from Phase 1A (only the MCC holds the private key needed to do so)
2. Re-encrypting K under the drone's public key
3. Signing (TS_MCC || RN_MCC || ID_MCC || ciphertext) with its private key

The drone verifies the MCC signature and confirms that the decrypted K matches the value it originally sent.

### Outcome

Both parties prove possession of their private keys through digital signatures. The shared secret K acts as a challenge-response element: only the legitimate MCC can decrypt K from Phase 1A, and only the legitimate drone can decrypt K from Phase 1B and confirm that it matches.

---

## Session Key Security

```
SK = SHA-256(K || TS_i || TS_MCC || RN_i || RN_MCC)
```

The session key is bound to:

- **K:** the shared secret, known only to the two authenticated parties
- **TS_i, TS_MCC:** timestamps from both sides, providing freshness
- **RN_i, RN_MCC:** nonces from both sides, providing uniqueness

Each session yields a distinct key. The session key is never transmitted; both sides derive it independently.

Key confirmation uses HMAC-SHA256: the drone sends HMAC_SK(ID_Di || TS_final), and the MCC recomputes it with its own derived SK. A mismatch indicates a protocol failure or an attack, and the MCC blocks the drone ID.

---

## Group Key Security

```
GK = SHA-256(SK_D1 || SK_D2 || ... || SK_Dn || KR_MCC)
```

SK_Di are the session keys of all authenticated drones and KR_MCC is the MCC private key.

Properties:

- The group key depends on every active session key. If any drone's session key changes (for example after re-authentication), the group key changes.
- Including the MCC private key ensures that only the MCC can derive the correct group key.
- The group key is delivered to each drone individually, encrypted with that drone's session key using AES-256-CBC and authenticated with HMAC-SHA256.

Broadcast commands are encrypted under the group key with AES-256-CBC and authenticated with HMAC-SHA256 keyed by the group key.

---

## Integrity and Authenticity

### Digital Signatures (Phases 0, 1A, 1B)

ElGamal signatures authenticate parameter initialization and the mutual authentication messages. The signed data covers every protocol field, which prevents selective modification.

### HMAC-SHA256 (Phases 2 and 3)

After session key establishment, integrity and authenticity are provided by HMAC-SHA256:

- Phase 2: session key confirmation (HMAC over drone ID and timestamp)
- Phase 3: group key distribution (HMAC over opcode, IV and ciphertext, keyed with the session key)
- Phase 3: broadcast commands (HMAC over opcode, IV and ciphertext, keyed with the group key)

HMAC verification uses constant-time comparison (`hmac.compare_digest`) to prevent timing side channels.

---

## Forward Secrecy

ElGamal encryption of K in Phases 1A and 1B uses an ephemeral random value k that is discarded after use. An attacker who later obtains a long-term private key still cannot recover K from a recorded ciphertext without the specific k used in that session.

This is not equivalent to an ephemeral Diffie-Hellman exchange. The long-term key is used directly for decryption, so an attacker who has recorded ciphertexts and later compromises the long-term private key can decrypt K from Phase 1A. The protocol does not provide perfect forward secrecy in the standard sense.

---

## Attack Simulations

The file `attacks.py` implements three attack scenarios.

### 1. Replay Attack (Phase 1A)

**Method:** The attacker builds a Phase 1A message with a timestamp 400 seconds in the past, exceeding the 300-second tolerance, and sends it to the MCC.

**Expected outcome:** The MCC computes the timestamp difference, finds that it exceeds `TIMESTAMP_TOLERANCE`, and rejects the message. The connection is not authenticated.

### 2. Man-in-the-Middle Parameter Tampering (Phase 0)

**Method:** The attacker connects to the MCC, receives the Phase 0 parameters, and demonstrates that replacing the 2048-bit prime p with a weak 256-bit prime is detected.

**Expected outcome:** Any modification to the parameters invalidates the MCC signature, and the drone verifies the signature before trusting any received value. The drone also independently checks that the actual bit length of p matches the claimed security level, which is a second defense against downgrade attacks.

### 3. Unauthorized Drone Access

**Method:** A drone with an unknown ID, absent from the MCC's authorized registry, generates its own key pair and attempts to complete the protocol.

**Expected outcome:** The MCC holds no public key for the unknown ID, cannot verify its signature, and rejects the connection.

---

## Limitations

### Educational Implementation

The asymmetric primitives are written from scratch for learning purposes. The big-integer arithmetic is not constant-time, ElGamal signatures are used without a standardized padding or hashing scheme, and the code has not been independently reviewed. It should not be used to protect real systems.

### Clock Synchronization

The protocol requires reasonably synchronized clocks between the MCC and drones (within five minutes). Larger skew causes authentication to fail.

### Simulated PKI

The MCC generates drone key pairs and writes private keys to files, which simulates a public key infrastructure. A production deployment would need a certificate authority and a secure provisioning mechanism.

### Replay Within the Timestamp Window

Replay protection relies on the timestamp window and on the MCC's fresh nonce affecting the session key. The MCC does not keep a cache of previously seen drone nonces, so a nonce cache would be a worthwhile hardening step.

### Denial of Service

No rate limiting, connection throttling or resource quotas are implemented. An attacker could exhaust MCC resources by flooding it with connection requests.

### Group Key Recomputation

The group key is recomputed from all active session keys on every broadcast. If a drone disconnects and reconnects, the group key differs from the previous one only if that drone's session key changes.

---

## Recommended Improvements

1. Replace ElGamal key transport with an ephemeral Diffie-Hellman or ECDH exchange for perfect forward secrecy.
2. Use an authenticated encryption mode such as AES-GCM in place of AES-CBC with a separate HMAC.
3. Issue drone identities through a certificate authority with revocation.
4. Add rate limiting and a nonce cache on the MCC.
5. Use vetted, constant-time cryptographic libraries in any real deployment.
