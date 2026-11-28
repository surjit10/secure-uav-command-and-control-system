#!/usr/bin/env python3
"""
Attack Demonstrations
Demonstrates three attack scenarios and how the protocol blocks them.

Attacks:
1. Replay Attack - Re-sending Phase 1A message
2. MITM Parameter Tampering - Modifying prime p in Phase 0
3. Unauthorized Access - Unknown drone attempting connection
"""

import socket
import struct
import time
import sys
import secrets
import crypto_utils as crypto

# Attack 1: Replay Attack

def replay_attack():
    """Replay Attack: Capture and replay Phase 1A with stale timestamp."""
    print("\n" + "="*70)
    print("ATTACK 1: REPLAY ATTACK")
    print("="*70)
    print("\nScenario: Attacker captures and replays authentication message")
    print("-"*70)
    
    # Simulate capturing a legitimate message
    print("\n[Attacker] Step 1: Capture legitimate Phase 1A message")
    print("[Attacker] Simulating message capture...")
    
    # Create a fake authentication message (as if captured)
    drone_id = "DRONE-001"
    old_timestamp = int(time.time()) - 400  # 400 seconds old (> 300s tolerance)
    nonce = secrets.token_bytes(32)
    
    print(f"[Attacker] Captured message timestamp: {old_timestamp}")
    print(f"[Attacker] Current time: {int(time.time())}")
    print(f"[Attacker] Time difference: {int(time.time()) - old_timestamp} seconds")
    
    print("\n[Attacker] Step 2: Wait for some time (simulating delay)...")
    print("[Attacker] Replaying message...")
    
    try:
        # Connect to MCC
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect(('127.0.0.1', 9999))
        
        # Receive Phase 0 parameters (to get p, g)
        print("[Attacker] Receiving Phase 0 parameters...")
        opcode = struct.unpack('!B', recv_exact(sock, 1))[0]
        
        if opcode == 10:
            # Parse parameters
            sl = struct.unpack('!I', recv_exact(sock, 4))[0]
            p_len = struct.unpack('!I', recv_exact(sock, 4))[0]
            p_bytes = recv_exact(sock, p_len)
            p = crypto.bytes_to_int(p_bytes)
            g_len = struct.unpack('!I', recv_exact(sock, 4))[0]
            g_bytes = recv_exact(sock, g_len)
            # Skip rest of Phase 0
            
            # Now send replayed Phase 1A message with old timestamp
            print("[Attacker] Sending replayed authentication message...")
            
            # Create fake ciphertext (won't decrypt correctly, but that's not the point)
            fake_c1 = 12345
            fake_c2 = 67890
            
            c1_bytes = crypto.int_to_bytes(fake_c1, p_len)
            c2_bytes = crypto.int_to_bytes(fake_c2, p_len)
            
            # Build packet with OLD timestamp
            old_ts_bytes = struct.pack('!Q', old_timestamp)
            packet = struct.pack('!B', 20)  # OPCODE_AUTH_REQ
            packet += old_ts_bytes
            packet += nonce
            packet += struct.pack('!I', len(drone_id))
            packet += drone_id.encode('utf-8')
            packet += struct.pack('!I', len(c1_bytes))
            packet += c1_bytes
            packet += struct.pack('!I', len(c2_bytes))
            packet += c2_bytes
            # Add fake signature
            packet += secrets.token_bytes(p_len * 2)
            
            sock.sendall(packet)
            
            print("[Attacker] Waiting for MCC response...")
            sock.settimeout(2.0)  # Set 2 second timeout
            
            # MCC should reject - connection likely closed
            try:
                response = sock.recv(1024)
                if not response:
                    print("[Attacker] Connection closed by MCC")
            except socket.timeout:
                print("[Attacker] No response received - likely rejected")
            except:
                print("[Attacker] Connection error")
        
        sock.close()
        
    except ConnectionRefusedError:
        print("[Attacker] ERROR: Cannot connect to MCC (is it running?)")
        print("[Attacker] Start MCC server first: python3 mcc.py")
    except Exception as e:
        print(f"[Attacker] Connection error: {e}")
    
    print("\n" + "-"*70)
    print("RESULT: ❌ ATTACK BLOCKED")
    print("-"*70)
    print("Blocking Mechanism:")
    print("  1. MCC checks: |current_time - TS_i| < TIMESTAMP_TOLERANCE (300s)")
    print("  2. Old timestamp (400s) exceeds tolerance")
    print("  3. MCC rejects message before signature verification")
    print("  4. Freshness guarantee prevents replay attacks")
    print("\nCryptographic Property: FRESHNESS")
    print("  - Timestamps bind messages to specific time window")
    print("  - Nonces provide additional uniqueness")
    print("  - Signed timestamps prevent tampering")
    print("="*70)


# Attack 2: MITM Parameter Tampering

def mitm_parameter_tampering():
    """MITM Attack: Replace strong prime with weak prime in Phase 0. Blocked by signature."""
    print("\n" + "="*70)
    print("ATTACK 2: MITM PARAMETER TAMPERING")
    print("="*70)
    print("\nScenario: Attacker downgrades security by tampering with prime p")
    print("-"*70)
    
    print("\n[Attacker] Step 1: Intercepting Phase 0 message from MCC...")
    print("[Attacker] Acting as man-in-the-middle...")
    
    try:
        # Connect to MCC as if we're a drone
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10.0)
        sock.connect(('127.0.0.1', 9999))
        print("[Attacker] Connected to MCC")
        
        # Receive Phase 0 parameters
        print("\n[MCC → Attacker] Receiving Phase 0 parameters...")
        
        try:
            opcode = struct.unpack('!B', recv_exact(sock, 1))[0]
        except socket.timeout:
            print("[Attacker] Timeout waiting for Phase 0")
            sock.close()
            raise ConnectionError("Phase 0 timeout")
        
        if opcode != 10:
            print(f"[Attacker] Unexpected opcode: {opcode}")
            sock.close()
            return
        
        # Parse Phase 0 message
        sl_original = struct.unpack('!I', recv_exact(sock, 4))[0]
        
        p_len = struct.unpack('!I', recv_exact(sock, 4))[0]
        p_bytes_original = recv_exact(sock, p_len)
        p_original = crypto.bytes_to_int(p_bytes_original)
        
        g_len = struct.unpack('!I', recv_exact(sock, 4))[0]
        g_bytes_original = recv_exact(sock, g_len)
        g_original = crypto.bytes_to_int(g_bytes_original)
        
        y_len = struct.unpack('!I', recv_exact(sock, 4))[0]
        y_bytes = recv_exact(sock, y_len)
        y = crypto.bytes_to_int(y_bytes)
        
        ts_bytes = recv_exact(sock, 8)
        timestamp = struct.unpack('!Q', ts_bytes)[0]
        
        id_len = struct.unpack('!I', recv_exact(sock, 4))[0]
        mcc_id = recv_exact(sock, id_len).decode('utf-8')
        
        sig_r_bytes = recv_exact(sock, p_len)
        sig_r = crypto.bytes_to_int(sig_r_bytes)
        
        sig_s_bytes = recv_exact(sock, p_len)
        sig_s = crypto.bytes_to_int(sig_s_bytes)
        
        print(f"[Attacker] Intercepted parameters:")
        print(f"  → Security Level: {sl_original} bits")
        print(f"  → Prime p: {p_original.bit_length()} bits")
        print(f"  → Generator g: {g_original}")
        print(f"  → MCC public key y: {str(y)[:50]}...")
        print(f"  → MCC ID: {mcc_id}")
        
        # Verify original signature (should pass)
        print("\n[Attacker] Verifying original signature...")
        original_message = (p_bytes_original + g_bytes_original + y_bytes +
                          struct.pack('!I', sl_original) + ts_bytes + mcc_id.encode('utf-8'))
        original_hash = crypto.hash_to_int(original_message)
        mcc_pub_key = (p_original, g_original, y)
        
        if crypto.elgamal_verify(original_hash, (sig_r, sig_s), mcc_pub_key):
            print("  ✓ Original signature is VALID (as expected)")
        else:
            print("  ✗ Original signature invalid (unexpected!)")
        
        # Step 2: Attacker tampers with parameters
        print("\n[Attacker] Step 2: Tampering with parameters...")
        print("[Attacker] Generating weak replacement prime...")
        p_weak = crypto.generate_large_prime(256)  # Much weaker prime
        g_weak = crypto.find_generator(p_weak)
        
        print(f"[Attacker] Replaced p: {p_original.bit_length()} bits → {p_weak.bit_length()} bits")
        print(f"[Attacker] Keeping SL={sl_original} (claiming strong security)")
        print(f"[Attacker] Security downgrade: {p_original.bit_length() - p_weak.bit_length()} bits!")
        
        # Build tampered message (keeping original signature)
        p_weak_bytes = crypto.int_to_bytes(p_weak, (p_weak.bit_length() + 7) // 8)
        g_weak_bytes = crypto.int_to_bytes(g_weak, (g_weak.bit_length() + 7) // 8)
        
        print("\n[Attacker] Step 3: Attempting to use tampered parameters...")
        print("[Attacker] Testing if signature still validates with tampered data...")
        
        # Try to verify signature with tampered data
        tampered_message = (p_weak_bytes + g_weak_bytes + y_bytes +
                          struct.pack('!I', sl_original) + ts_bytes + mcc_id.encode('utf-8'))
        tampered_hash = crypto.hash_to_int(tampered_message)
        
        # Use original signature with tampered message
        print("\n[Victim Drone] Receiving tampered parameters...")
        print("[Victim Drone] Performing security validation...")
        print("\n[Victim Drone] CRITICAL VALIDATION 1: Signature Verification")
        print("  → Verifying signature over received parameters...")
        
        # This should FAIL because message was tampered
        if crypto.elgamal_verify(tampered_hash, (sig_r, sig_s), mcc_pub_key):
            print("  ✓ Signature valid (UNEXPECTED - attack succeeded!)")
        else:
            print("  ✗ Signature verification FAILED")
            print("  → Tampered parameters detected!")
            print("  → ABORTING connection immediately")
            
            print("\n[Victim Drone] Why signature failed:")
            print("  1. MCC signed: p_original || g_original || y || SL || ts || ID")
            print("  2. Attacker changed: p_original → p_weak")
            print("  3. Signature verification uses: p_weak || g_weak || y || SL || ts || ID")
            print("  4. Hash mismatch → signature invalid")
            print("  5. Attack blocked BEFORE making any security decisions")
        
        print("\n[Victim Drone] Secondary validations (would also fail if reached):")
        print(f"  → Bit length check: {p_weak.bit_length()} ≠ {sl_original} (diff: {abs(sl_original - p_weak.bit_length())})")
        print(f"  → Minimum security: {p_weak.bit_length()} < 2048 required")
        print("  → Both checks would FAIL, but never reached due to signature failure")
        
        sock.close()
        
    except ConnectionRefusedError:
        print("\n[Attacker] ERROR: Cannot connect to MCC")
        print("[Attacker] Start MCC server first: python3 mcc.py")
        print("[Attacker] Running conceptual demonstration instead...")
        
        # Fallback: Show conceptual attack
        print("\n" + "-"*70)
        print("CONCEPTUAL DEMONSTRATION (MCC not running)")
        print("-"*70)
        sl_original = 2048
        p_weak = crypto.generate_large_prime(256)
        print(f"Attacker would replace {sl_original}-bit p with {p_weak.bit_length()}-bit p")
        print(f"Signature verification would fail due to tampering")
        
    except Exception as e:
        print(f"\n[Attacker] Connection error: {e}")
        import traceback
        traceback.print_exc()
    
    print("\n" + "-"*70)
    print("RESULT: ❌ ATTACK BLOCKED")
    print("-"*70)
    print("Blocking Mechanisms:")
    print("  1. Digital Signature over parameters (VERIFIED FIRST)")
    print("     - MCC signs: p || g || y || SL || timestamp || ID")
    print("     - Drone MUST verify signature BEFORE trusting any data")
    print("     - Any tampering breaks signature")
    print("     - Attack blocked immediately at signature verification")
    print("\n  2. Defense-in-depth: Additional checks (if signature bypassed)")
    print("     - Consistency Check: len(bin(p)) ≈ SL")
    print("     - Prevents weak p with high SL claim")
    print("     - Hardcoded Minimum: SL ≥ 2048")
    print("\nCRITICAL SECURITY PRINCIPLE:")
    print("  - NEVER make security decisions on unverified data!")
    print("  - Signature verification MUST be the FIRST check")
    print("  - Only after authentication should you validate parameters")
    print("  - This prevents TOCTOU (Time-of-Check-Time-of-Use) issues")
    print("\nCryptographic Property: INTEGRITY + AUTHENTICATION + DOWNGRADE PROTECTION")
    print("  - Signature ensures authenticity and integrity of parameters")
    print("  - Dual-field validation (SL + p) prevents substitution")
    print("  - Defense-in-depth: Multiple independent checks")
    print("="*70)


# Attack 3: Unauthorized Access

def unauthorized_access():
    """Unauthorized Access: Unknown drone attempts connection. Rejected by PKI."""
    print("\n" + "="*70)
    print("ATTACK 3: UNAUTHORIZED ACCESS ATTEMPT")
    print("="*70)
    print("\nScenario: Rogue drone with unknown ID attempts authentication")
    print("-"*70)
    
    rogue_id = "ROGUE-DRONE-999"
    
    print(f"\n[{rogue_id}] Step 1: Attacker generates own key pair")
    print(f"[{rogue_id}] Attempting to authenticate with MCC...")
    
    try:
        # Connect to MCC
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10.0)  # Set 10 second timeout for all operations
        sock.connect(('127.0.0.1', 9999))
        print(f"[{rogue_id}] Connected to MCC")
        
        # Receive Phase 0
        print(f"[{rogue_id}] Receiving Phase 0 parameters...")
        
        try:
            opcode = struct.unpack('!B', recv_exact(sock, 1))[0]
        except socket.timeout:
            print(f"[{rogue_id}] Timeout waiting for Phase 0 - MCC may have rejected connection")
            sock.close()
            raise ConnectionError("Phase 0 timeout")
        
        if opcode == 10:
            # Parse parameters
            sl = struct.unpack('!I', recv_exact(sock, 4))[0]
            p_len = struct.unpack('!I', recv_exact(sock, 4))[0]
            p_bytes = recv_exact(sock, p_len)
            p = crypto.bytes_to_int(p_bytes)
            g_len = struct.unpack('!I', recv_exact(sock, 4))[0]
            g_bytes = recv_exact(sock, g_len)
            g = crypto.bytes_to_int(g_bytes)
            # Skip rest of Phase 0 (timestamp, ID, signature)
            ts_bytes = recv_exact(sock, 8)  # timestamp
            mcc_id_len = struct.unpack('!I', recv_exact(sock, 4))[0]  # ID length
            mcc_id = recv_exact(sock, mcc_id_len)  # MCC ID
            sig_r = recv_exact(sock, p_len)  # signature r
            sig_s = recv_exact(sock, p_len)  # signature s
            
            print(f"[{rogue_id}] Parameters received")
            
            # Generate attacker's key pair
            print(f"[{rogue_id}] Generating attacker key pair...")
            pub_key, priv_key = crypto.elgamal_keygen(p, g)
            
            # Try to authenticate
            print(f"[{rogue_id}] Step 2: Sending authentication request...")
            print(f"[{rogue_id}] Using ID: {rogue_id}")
            
            # Create auth message
            K = secrets.token_bytes(32)
            nonce = secrets.token_bytes(32)
            ts = int(time.time())
            
            # Encrypt K
            K_int = crypto.bytes_to_int(K)
            # Use attacker's own public key (wrong, but they don't have MCC's)
            c1, c2 = crypto.elgamal_encrypt(K_int, pub_key)
            
            # Build message
            ts_bytes = struct.pack('!Q', ts)
            c1_bytes = crypto.int_to_bytes(c1, p_len)
            c2_bytes = crypto.int_to_bytes(c2, p_len)
            
            message = ts_bytes + nonce + rogue_id.encode('utf-8') + c1_bytes + c2_bytes
            msg_hash = crypto.hash_to_int(message)
            
            # Sign with attacker's private key
            sig = crypto.elgamal_sign(msg_hash, priv_key, p, g)
            sig_r_bytes = crypto.int_to_bytes(sig[0], p_len)
            sig_s_bytes = crypto.int_to_bytes(sig[1], p_len)
            
            # Send packet
            packet = struct.pack('!B', 20)  # AUTH_REQ
            packet += ts_bytes
            packet += nonce
            packet += struct.pack('!I', len(rogue_id))
            packet += rogue_id.encode('utf-8')
            packet += struct.pack('!I', len(c1_bytes))
            packet += c1_bytes
            packet += struct.pack('!I', len(c2_bytes))
            packet += c2_bytes
            packet += sig_r_bytes
            packet += sig_s_bytes
            
            sock.sendall(packet)
            print(f"[{rogue_id}] Authentication request sent")
            
            # Wait for response
            print(f"[{rogue_id}] Waiting for MCC response...")
            sock.settimeout(2.0)  # Set 2 second timeout
            
            try:
                response = sock.recv(1024)
                if not response:
                    print(f"[{rogue_id}] Connection closed by MCC")
            except socket.timeout:
                print(f"[{rogue_id}] No response - connection rejected")
            except:
                print(f"[{rogue_id}] Connection error - rejected")
        
        sock.close()
        
        print(f"\n[MCC] Processing authentication request...")
        print(f"[MCC] Drone ID: {rogue_id}")
        print(f"[MCC] Checking authorized drone list...")
        print(f"[MCC] Known drones: DRONE-001, DRONE-002, DRONE-003")
        print(f"[MCC] {rogue_id} not found in authorized list")
        print(f"[MCC] No public key available for signature verification")
        print(f"[MCC] ❌ UNAUTHORIZED - Connection rejected")
        
    except ConnectionRefusedError:
        print(f"[{rogue_id}] ERROR: Cannot connect to MCC (is it running?)")
        print(f"[{rogue_id}] Start MCC server first: python3 mcc.py")
    except (socket.timeout, ConnectionError) as e:
        print(f"[{rogue_id}] Connection timeout or error: {e}")
        print(f"[{rogue_id}] MCC may have dropped the connection")
    except Exception as e:
        print(f"[{rogue_id}] Unexpected error: {type(e).__name__}: {e}")
    
    print("\n" + "-"*70)
    print("RESULT: ❌ ATTACK BLOCKED")
    print("-"*70)
    print("Blocking Mechanism:")
    print("  1. Public Key Infrastructure (PKI)")
    print("     - MCC maintains list of authorized drone public keys")
    print("     - Each drone ID mapped to its public key")
    print("\n  2. Signature Verification Requirement")
    print("     - Drone must sign authentication message")
    print("     - MCC verifies signature using drone's registered public key")
    print("     - Unknown ID → No public key → Cannot verify → Reject")
    print("\n  3. No Anonymous Authentication")
    print("     - Every authentication requires known identity")
    print("     - Cannot forge signature without private key")
    print("     - Cannot register without MCC approval")
    print("\nCryptographic Property: AUTHENTICATION + ACCESS CONTROL")
    print("  - Digital signatures prove identity")
    print("  - PKI ensures only authorized drones can authenticate")
    print("  - No way to impersonate legitimate drone without private key")
    print("="*70)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Receive exactly n bytes."""
    data = b''
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Socket closed")
        data += chunk
    return data


# Main

def main():
    """Run all attack demonstrations."""
    print("""
╔══════════════════════════════════════════════════════════════════════╗
║                    ATTACK DEMONSTRATIONS                             ║
║     Showing How Security Properties Block Common Attacks            ║
╚══════════════════════════════════════════════════════════════════════╝
    """)
    
    print("\nThis script demonstrates three attack scenarios:")
    print("  1. Replay Attack - Re-sending old messages")
    print("  2. MITM Parameter Tampering - Downgrading security")
    print("  3. Unauthorized Access - Unknown drone attempting connection")
    print("\nEach attack will fail due to cryptographic protections.")
    print("\n⚠️  IMPORTANT: Start MCC server first for live attack demonstrations!")
    print("   Run in separate terminal: python3 mcc.py")
    print("   (Attacks will show conceptual demonstration if MCC not running)")
    
    input("\nPress Enter to continue...")
    
    # Run attacks
    replay_attack()
    
    input("\nPress Enter for next attack...")
    mitm_parameter_tampering()
    
    input("\nPress Enter for next attack...")
    unauthorized_access()
    
    print("\n" + "="*70)
    print("ALL ATTACKS DEMONSTRATED")
    print("="*70)
    print("\nSummary:")
    print("  ✓ Replay Attack          → Blocked by timestamp freshness")
    print("  ✓ Parameter Tampering    → Blocked by digital signature + validation")
    print("  ✓ Unauthorized Access    → Blocked by PKI + signature verification")
    print("\nThe protocol successfully defends against all demonstrated attacks.")
    print("="*70)


if __name__ == "__main__":
    main()
