# Secure UAV Command and Control System

A distributed Command and Control (C2) system for UAV fleets, secured by a mutual authentication and key establishment protocol built on a from-scratch ElGamal implementation. A Mission Control Center (MCC) acts as the root of trust, authenticates each drone, establishes per-session keys, and securely broadcasts commands to the whole fleet using a derived group key.

**Author:** Surjit Mandal
**Context:** Academic project, CS8.403 System and Network Security, International Institute of Information Technology, Hyderabad
**Language:** Python 3 (socket programming, multithreading, applied cryptography)

---

## Project Summary

| Area | Details |
|---|---|
| Problem | Drones must prove their identity to a ground station, and the ground station must prove its identity to the drones, over an untrusted network. Commands must reach every authenticated drone confidentially and with integrity. |
| Approach | Signed parameter distribution, ElGamal-based mutual authentication with timestamps and nonces, HMAC-confirmed session keys, and an AES-256-CBC plus HMAC-SHA256 group broadcast channel. |
| Cryptography | ElGamal encryption and digital signatures, Miller-Rabin primality testing, safe prime generation, extended Euclidean algorithm and square-and-multiply, all implemented manually without any asymmetric crypto library. |
| Security validation | Three attack simulations: replay, man-in-the-middle parameter tampering and downgrade, and unauthorized drone access. |
| Size | About 2,400 lines of Python across four modules. |

---

## Key Features

- Manual implementation of ElGamal key generation, encryption, decryption, signing and verification at a 2048-bit security level.
- Mutual authentication between the MCC and every drone, with signatures over all protocol fields to prevent selective modification.
- Freshness protection using 256-bit nonces and timestamps validated inside a 300-second window.
- Per-session key derivation bound to both parties' nonces and timestamps, confirmed with HMAC-SHA256.
- Group key derivation and per-drone encrypted distribution, followed by authenticated encrypted broadcast commands (encrypt-then-MAC).
- Downgrade protection: drones enforce a hardcoded 2048-bit minimum and verify that the prime's actual bit length matches the claimed security level.
- Constant-time tag comparison (`hmac.compare_digest`) to avoid timing leaks during HMAC verification.
- Multithreaded MCC server with a thread-safe fleet registry and an interactive operator console.

---

## Threat Model

The analysis assumes a network attacker who can observe all traffic, capture and replay messages, modify messages in transit, and connect using fabricated identities. The attacker does not hold any legitimate private key.

| Threat | Mitigation in this system |
|---|---|
| Spoofing of a drone or the MCC | Digital signatures verified against registered public keys; unknown drone IDs are rejected |
| Replay of captured messages | Timestamp window plus fresh nonces bound into the session key |
| Tampering with parameters in transit | MCC signature over all Phase 0 fields, verified before any value is trusted |
| Cryptographic downgrade | Hardcoded 2048-bit minimum and prime bit length consistency check on the drone |
| Message modification after key setup | HMAC-SHA256 on session confirmation, group key distribution and broadcast commands |
| Timing side channel on tag checks | Constant-time comparison |

See [SECURITY.md](SECURITY.md) for the full analysis, including forward secrecy discussion and known limitations.

---

## Cryptographic Design

All asymmetric operations are implemented in `crypto_utils.py`.

| Primitive | Implementation |
|---|---|
| Modular exponentiation | Square-and-multiply (`mod_exp`) |
| Modular inverse | Extended Euclidean algorithm (`mod_inverse`) |
| Primality testing | Miller-Rabin, 40 rounds (`is_prime`) |
| Prime generation | Random candidates tested with Miller-Rabin (`generate_large_prime`) |
| Safe prime generation | p = 2q + 1 form (`generate_safe_prime`) |
| Generator search | Primitive root search (`find_generator`) |
| Key generation | y = g^x mod p (`elgamal_keygen`) |
| Encryption | c1 = g^k mod p, c2 = m * y^k mod p (`elgamal_encrypt`) |
| Decryption | m = c2 * (c1^x)^(-1) mod p (`elgamal_decrypt`) |
| Signature | r = g^k mod p, s = (h - x*r) * k^(-1) mod (p - 1) (`elgamal_sign`) |
| Verification | g^h is congruent to y^r * r^s mod p (`elgamal_verify`) |

Symmetric and integrity primitives come from standard libraries: SHA-256 and HMAC-SHA256 from `hashlib` and `hmac`, randomness from `secrets`, and AES-256-CBC from the `cryptography` package (used only in Phase 3).

---

## Protocol Overview

### Phase 0: Parameter Initialization
The MCC sends its parameters (p, g, public key y), a timestamp, its identity string and a signature over all fields. The drone verifies:
1. The signature.
2. That the bit length of p matches the claimed security level (within one bit).
3. That the security level is at least 2048 bits.
4. That the timestamp is within the 300-second window.

### Phase 1A: Drone Authentication Request
The drone generates a 256-bit shared secret K and encrypts it under the MCC public key. It adds a 256-bit nonce RN_i and a timestamp TS_i, signs (TS_i || RN_i || ID || ciphertext), and sends the message. The MCC checks the timestamp, verifies the signature using the drone's registered public key, and decrypts K.

### Phase 1B: MCC Authentication Response
The MCC re-encrypts K under the drone's public key, adds its own nonce RN_MCC and timestamp TS_MCC, signs (TS_MCC || RN_MCC || ID_MCC || ciphertext), and replies. The drone verifies the signature, decrypts, and confirms that the recovered K equals the K it originally sent.

### Phase 2: Session Key Confirmation
Both sides independently derive the session key:

```
SK = SHA-256(K || TS_i || TS_MCC || RN_i || RN_MCC)
```

The drone sends an HMAC-SHA256 tag over (ID_Di || TS_final) keyed with SK. On a match, the MCC registers the drone and responds with OPCODE 50 (SUCCESS). On a mismatch, it responds with OPCODE 60 (ERR_MISMATCH) and blocks the drone ID.

### Phase 3: Group Key Distribution and Broadcast
When the operator issues a broadcast, the MCC derives a group key:

```
GK = SHA-256(SK_D1 || SK_D2 || ... || SK_Dn || KR_MCC)
```

KR_MCC is the MCC private key. The group key is encrypted for each drone with AES-256-CBC under that drone's session key and authenticated with HMAC-SHA256. The broadcast command is then encrypted under the group key with AES-256-CBC and authenticated with HMAC-SHA256.

### Protocol Opcodes

| Opcode | Name | Direction | Purpose |
|--------|------|-----------|---------|
| 10 | PARAM_INIT | MCC to Drone | Phase 0: signed cryptographic parameters |
| 20 | AUTH_REQ | Drone to MCC | Phase 1A: encrypted K and signature |
| 30 | AUTH_RES | MCC to Drone | Phase 1B: re-encrypted K and signature |
| 40 | SK_CONFIRM | Drone to MCC | Phase 2: HMAC confirmation of session key |
| 50 | SUCCESS | MCC to Drone | Phase 2: authentication successful |
| 60 | ERR_MISMATCH | MCC to Drone | Phase 2: HMAC verification failed |
| 70 | GROUP_KEY | MCC to Drone | Phase 3: AES-encrypted group key and HMAC |
| 80 | GROUP_CMD | MCC to Drone | Phase 3: AES-encrypted broadcast command and HMAC |
| 90 | SHUTDOWN | MCC to Drone | Graceful connection termination |

---

## Attack Simulations

`attacks.py` demonstrates the protocol's resistance to three attack classes.

| Attack | Method | Result |
|---|---|---|
| Replay (Phase 1A) | A Phase 1A message is built with a timestamp 400 seconds in the past | Rejected by the MCC because the timestamp difference exceeds the 300-second tolerance |
| Parameter tampering and downgrade (Phase 0) | The 2048-bit prime is replaced with a weak 256-bit prime | Detected: the signature no longer verifies, and the bit length check independently fails |
| Unauthorized drone | A drone with an unregistered ID generates its own keys and attempts to authenticate | Rejected: the MCC has no registered public key for that ID, so the signature cannot be verified |

---

## System Architecture

The MCC runs a listener thread that accepts TCP connections. Each drone connection is handled by a dedicated worker thread for Phases 0 to 2. A thread-safe fleet registry stores each authenticated drone's ID, socket, session key, authentication time and address.

### Operator Console

| Command | Description |
|---|---|
| `list` | Show authenticated drones with ID, address and authentication time |
| `broadcast <command>` | Derive the group key and send an encrypted command to all drones |
| `shutdown` | Send OPCODE 90 to all drones, close connections and exit |

---

## Project Structure

| File | Description |
|------|-------------|
| `crypto_utils.py` | ElGamal implementation, modular arithmetic, Miller-Rabin, SHA-256, HMAC-SHA256, AES-256-CBC wrapper, session and group key derivation |
| `mcc.py` | MCC server: parameter generation, multithreaded drone handling, fleet registry, group key distribution, operator console |
| `drone.py` | Drone client: parameter validation, mutual authentication, session key confirmation, group key reception and command decryption |
| `attacks.py` | Replay, parameter tampering and unauthorized access demonstrations |
| `SECURITY.md` | Threat model, freshness guarantees, key security analysis and limitations |
| `README.md` | Project documentation |

---

## Getting Started

### Prerequisites

- Python 3.8 or later
- The `cryptography` package (used only for AES-256-CBC in Phase 3)

```bash
pip install cryptography
```

### Run the System

1. Start the MCC in the first terminal.

```bash
python3 mcc.py
```

   The MCC generates a 2048-bit prime and a generator, creates key pairs for itself and three drones (DRONE-001, DRONE-002, DRONE-003), and listens on `127.0.0.1:9999`. Drone private key files are written to the working directory.

2. Start each drone in its own terminal.

```bash
python3 drone.py DRONE-001
python3 drone.py DRONE-002
python3 drone.py DRONE-003
```

3. Once the drones have authenticated, use the MCC console.

```
MCC> list
MCC> broadcast RETURN_TO_BASE
MCC> shutdown
```

### Run the Attack Simulations

```bash
python3 attacks.py
```

For the live network scenarios, start the MCC in a separate terminal first.

---

## Performance

Using the `benchmark_modexp` function in `crypto_utils.py`, 2048-bit modular exponentiation averaged roughly 30 ms on the test machine (individual timings of 30 to 32 ms). Generating the 2048-bit prime at startup took roughly 29 seconds. Results depend on hardware.

---

## Design Constraints

- All asymmetric operations (modular exponentiation, modular inverse, ElGamal key generation, encryption, decryption, signing and verification) are written from scratch. Python's built-in three-argument `pow` is not used.
- Permitted libraries: `hashlib`, `hmac`, `secrets` and `os.urandom`, plus `cryptography.hazmat` for AES-256-CBC in Phase 3 only.
- Not used: OpenSSL wrappers, `Crypto.PublicKey.ElGamal`, `cryptography.hazmat.primitives.asymmetric`, `ssl`, `paramiko`, or any other prebuilt asymmetric cryptography module.

---

## Limitations and Future Work

This is an educational implementation and is not intended for production use.

- The manual big-integer arithmetic is not constant-time and is therefore not hardened against timing side channels.
- Key distribution is simulated: the MCC generates drone key pairs and writes private keys to local files. A real deployment needs a certificate authority and a secure provisioning process.
- Forward secrecy is limited. Ephemeral encryption randomness is used, but long-term keys are used directly for decryption, so this is not equivalent to an ephemeral Diffie-Hellman exchange.
- There is no rate limiting or connection throttling, so the MCC is exposed to resource exhaustion.
- The protocol relies on loosely synchronized clocks (within five minutes).

Possible improvements: ephemeral Diffie-Hellman for forward secrecy, an authenticated encryption mode such as AES-GCM, certificate-based identity, rate limiting, and a nonce cache to reject replays inside the timestamp window.

---

## Skills Demonstrated

- Applied cryptography: public key encryption, digital signatures, hashing, MACs, key derivation, authenticated encryption
- Authentication protocol design and analysis: freshness, mutual authentication, key confirmation, downgrade resistance
- Threat modeling and attack simulation
- Secure network programming in Python: sockets, binary message framing, multithreading
- Security documentation: threat model, limitations and trade-off analysis

---

## Author

Surjit Mandal
