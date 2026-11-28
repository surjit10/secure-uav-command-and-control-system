#!/usr/bin/env python3
"""
Drone Client
Connects to MCC and completes authentication protocol.

Protocol Phases:
0. Receive and validate parameters from MCC
1A. Send authentication request
1B. Receive and validate MCC response
2. Confirm session key
3. Receive group key and commands
"""

import socket
import struct
import time
import sys
import secrets
from typing import Tuple, Optional
import crypto_utils as crypto

# Protocol Opcodes

OPCODE_PARAM_INIT = 10      # Phase 0: Crypto Parameters
OPCODE_AUTH_REQ = 20        # Phase 1A: Drone Authentication
OPCODE_AUTH_RES = 30        # Phase 1B: MCC Response
OPCODE_SK_CONFIRM = 40      # Phase 2: Session Key Verification
OPCODE_SUCCESS = 50         # Handshake Complete
OPCODE_ERR_MISMATCH = 60    # Verification Failed
OPCODE_GROUP_KEY = 70       # Phase 3: Group Key Distribution
OPCODE_GROUP_CMD = 80       # Phase 3: Broadcast Command
OPCODE_SHUTDOWN = 90        # Close Connection

# Security Parameters

MINIMUM_SECURITY_LEVEL = 2048  # Hardcoded safety minimum
TIMESTAMP_TOLERANCE = 300      # 5 minutes
NONCE_SIZE = 32               # 32 bytes = 256 bits


class DroneClient:
    """
    Drone Client implementing authentication protocol (Phases 0-3).
    """
    
    def __init__(self, drone_id: str, mcc_host: str = '127.0.0.1', mcc_port: int = 9999):
        """Initialize drone client with ID and MCC connection details."""
        self.drone_id = drone_id
        self.mcc_host = mcc_host
        self.mcc_port = mcc_port
        
        # Cryptographic parameters (received from MCC in Phase 0)
        self.p = None
        self.g = None
        self.security_level = None
        
        # Keys
        self.drone_public_key = None
        self.drone_private_key = None
        self.mcc_public_key = None
        
        # Session state
        self.session_key = None
        self.group_key = None
        self.socket = None
        
        print(f"[{drone_id}] Drone client initialized")
        print(f"[{drone_id}] Target MCC: {mcc_host}:{mcc_port}")
    
    def load_keys(self):
        """Load drone private key from file (simulated secure storage)."""
        try:
            # Load private key
            with open(f"{self.drone_id}_privkey.txt", 'r') as f:
                self.drone_private_key = int(f.read().strip())
            
            print(f"[{self.drone_id}] Loaded private key")
            return True
            
        except FileNotFoundError:
            print(f"[{self.drone_id}] ERROR: Private key file not found!")
            print(f"[{self.drone_id}] Run MCC server first to generate drone keys")
            return False
        except Exception as e:
            print(f"[{self.drone_id}] Error loading keys: {e}")
            return False

    def phase0_receive_params(self) -> bool:
        """Phase 0: Receive and validate cryptographic parameters from MCC."""
        try:
            # Receive opcode
            opcode = struct.unpack('!B', self._recv_exact(1))[0]
            if opcode != OPCODE_PARAM_INIT:
                print(f"[{self.drone_id}] Phase 0: Invalid opcode {opcode}")
                return False
            
            # Receive security level
            self.security_level = struct.unpack('!I', self._recv_exact(4))[0]
            
            # Receive p
            p_len = struct.unpack('!I', self._recv_exact(4))[0]
            p_bytes = self._recv_exact(p_len)
            self.p = crypto.bytes_to_int(p_bytes)
            
            # Receive g
            g_len = struct.unpack('!I', self._recv_exact(4))[0]
            g_bytes = self._recv_exact(g_len)
            self.g = crypto.bytes_to_int(g_bytes)
            
            # Receive MCC public key y
            mcc_y_len = struct.unpack('!I', self._recv_exact(4))[0]
            mcc_y_bytes = self._recv_exact(mcc_y_len)
            mcc_y = crypto.bytes_to_int(mcc_y_bytes)
            
            # Receive timestamp
            ts_bytes = self._recv_exact(8)
            timestamp = struct.unpack('!Q', ts_bytes)[0]
            
            # Receive MCC ID
            id_len = struct.unpack('!I', self._recv_exact(4))[0]
            mcc_id = self._recv_exact(id_len).decode('utf-8')
            
            # Receive signature
            sig_r_bytes = self._recv_exact(p_len)
            sig_s_bytes = self._recv_exact(p_len)
            sig_r = crypto.bytes_to_int(sig_r_bytes)
            sig_s = crypto.bytes_to_int(sig_s_bytes)
            
            print(f"[{self.drone_id}] Phase 0: Received parameters from {mcc_id}")
            print(f"[{self.drone_id}]   SL (claimed): {self.security_level} bits")
            print(f"[{self.drone_id}]   p (actual):   {self.p.bit_length()} bits")
            print(f"[DRONE] Received p,g,SL", flush=True)
            print(f"[DRONE] bitlen(p) =", self.p.bit_length(), flush=True)
            
            # CRITICAL VALIDATION 1: Verify MCC signature FIRST (before trusting any data)
            # Build message that was signed: p || g || y || SL || timestamp || MCC_ID
            message_signed = (p_bytes + g_bytes + mcc_y_bytes +
                            struct.pack('!I', self.security_level) + 
                            ts_bytes + mcc_id.encode('utf-8'))
            msg_hash = crypto.hash_to_int(message_signed)
            
            # Verify MCC signature with received public key
            mcc_temp_pubkey = (self.p, self.g, mcc_y)
            if not crypto.elgamal_verify(msg_hash, (sig_r, sig_s), mcc_temp_pubkey):
                print(f"[{self.drone_id}] Phase 0: MCC signature verification FAILED")
                print(f"[{self.drone_id}] Aborting - possible MITM attack")
                return False
            
            print(f"[{self.drone_id}] Phase 0: MCC signature verified ✓")
            
            # CRITICAL VALIDATION 2: Check actual p bit length matches claimed SL
            # (Now safe to check since signature verified data is authentic)
            actual_bits = self.p.bit_length()
            if abs(actual_bits - self.security_level) > 1:  # Allow 1-bit tolerance
                print(f"[{self.drone_id}] Phase 0: DOWNGRADE ATTACK DETECTED!")
                print(f"[{self.drone_id}]   Claimed SL: {self.security_level}")
                print(f"[{self.drone_id}]   Actual p bits: {actual_bits}")
                print(f"[{self.drone_id}] ABORTING CONNECTION")
                return False
            
            # CRITICAL VALIDATION 3: Check SL meets minimum requirement
            if self.security_level < MINIMUM_SECURITY_LEVEL:
                print(f"[{self.drone_id}] Phase 0: Security level too low!")
                print(f"[{self.drone_id}]   Required: {MINIMUM_SECURITY_LEVEL}")
                print(f"[{self.drone_id}]   Received: {self.security_level}")
                print(f"[{self.drone_id}] ABORTING CONNECTION")
                print(f"[DRONE] Security level too low. Aborting.", flush=True)
                return False
            
            # Generate drone public key now that we have verified p and g
            self.drone_public_key = (self.p, self.g, 
                                    crypto.mod_exp(self.g, self.drone_private_key, self.p))
            
            # Store verified MCC public key
            self.mcc_public_key = (self.p, self.g, mcc_y)
            
            # Check timestamp freshness
            current_time = int(time.time())
            if abs(current_time - timestamp) > TIMESTAMP_TOLERANCE:
                print(f"[{self.drone_id}] Phase 0: Timestamp too old")
                return False
            
            print(f"[{self.drone_id}] Phase 0: Parameters validated ✓")
            print(f"[{self.drone_id}]   Security level: {self.security_level} bits")
            
            return True
            
        except Exception as e:
            print(f"[{self.drone_id}] Phase 0 Error: {e}")
            import traceback
            traceback.print_exc()
            return False

    def phase1a_send_auth_request(self) -> Optional[dict]:
        """Phase 1A: Send authentication request to MCC."""
        try:
            # Generate random shared secret (256 bits = 32 bytes)
            K_Di_MCC = secrets.token_bytes(32)
            
            # Generate nonce
            RN_i = secrets.token_bytes(NONCE_SIZE)
            
            # Generate timestamp
            TS_i = int(time.time())
            TS_i_bytes = struct.pack('!Q', TS_i)
            
            # Encrypt K_Di,MCC with MCC public key (received and verified in Phase 0)
            # MCC public key is now authentic and verified by signature
            
            # Convert K_Di_MCC to integer for ElGamal encryption
            K_Di_MCC_int = crypto.bytes_to_int(K_Di_MCC)
            
            # Encrypt
            c1, c2 = crypto.elgamal_encrypt(K_Di_MCC_int, self.mcc_public_key)
            
            # Convert to bytes
            p_bytes_len = (self.p.bit_length() + 7) // 8
            c1_bytes = crypto.int_to_bytes(c1, p_bytes_len)
            c2_bytes = crypto.int_to_bytes(c2, p_bytes_len)
            
            # Build message to sign: TS_i || RN_i || ID_Di || C_i
            drone_id_bytes = self.drone_id.encode('utf-8')
            message_to_sign = TS_i_bytes + RN_i + drone_id_bytes + c1_bytes + c2_bytes
            msg_hash = crypto.hash_to_int(message_to_sign)
            
            # Sign message
            signature = crypto.elgamal_sign(msg_hash, self.drone_private_key, 
                                          self.p, self.g)
            sig_r_bytes = crypto.int_to_bytes(signature[0], p_bytes_len)
            sig_s_bytes = crypto.int_to_bytes(signature[1], p_bytes_len)
            
            # Build packet
            packet = struct.pack('!B', OPCODE_AUTH_REQ)
            packet += TS_i_bytes
            packet += RN_i
            packet += struct.pack('!I', len(drone_id_bytes))
            packet += drone_id_bytes
            packet += struct.pack('!I', len(c1_bytes))
            packet += c1_bytes
            packet += struct.pack('!I', len(c2_bytes))
            packet += c2_bytes
            packet += sig_r_bytes
            packet += sig_s_bytes
            
            # Send packet
            self.socket.sendall(packet)
            
            print(f"[{self.drone_id}] Phase 1A: Sent authentication request")
            print(f"[DRONE] Sending AUTH_REQ", flush=True)
            
            return {
                'K_Di_MCC': K_Di_MCC,
                'RN_i': RN_i,
                'TS_i': TS_i,
                'TS_i_bytes': TS_i_bytes
            }
            
        except Exception as e:
            print(f"[{self.drone_id}] Phase 1A Error: {e}")
            import traceback
            traceback.print_exc()
            return None

    def phase1b_receive_mcc_response(self, auth_data: dict) -> Optional[dict]:
        """Phase 1B: Receive and validate MCC response."""
        try:
            # Receive opcode
            opcode = struct.unpack('!B', self._recv_exact(1))[0]
            if opcode != OPCODE_AUTH_RES:
                print(f"[{self.drone_id}] Phase 1B: Invalid opcode {opcode}")
                return None
            
            # Receive timestamp
            TS_MCC_bytes = self._recv_exact(8)
            TS_MCC = struct.unpack('!Q', TS_MCC_bytes)[0]
            
            # Check timestamp freshness
            current_time = int(time.time())
            if abs(current_time - TS_MCC) > TIMESTAMP_TOLERANCE:
                print(f"[{self.drone_id}] Phase 1B: Timestamp too old")
                return None
            
            # Receive nonce
            RN_MCC = self._recv_exact(NONCE_SIZE)
            
            # Receive MCC ID
            id_len = struct.unpack('!I', self._recv_exact(4))[0]
            mcc_id = self._recv_exact(id_len).decode('utf-8')
            
            # Receive ciphertext
            c1_len = struct.unpack('!I', self._recv_exact(4))[0]
            c1_bytes = self._recv_exact(c1_len)
            c1 = crypto.bytes_to_int(c1_bytes)
            
            c2_len = struct.unpack('!I', self._recv_exact(4))[0]
            c2_bytes = self._recv_exact(c2_len)
            c2 = crypto.bytes_to_int(c2_bytes)
            
            # Receive signature
            p_bytes_len = (self.p.bit_length() + 7) // 8
            sig_r_bytes = self._recv_exact(p_bytes_len)
            sig_s_bytes = self._recv_exact(p_bytes_len)
            sig_r = crypto.bytes_to_int(sig_r_bytes)
            sig_s = crypto.bytes_to_int(sig_s_bytes)
            
            # CRITICAL: Verify MCC signature using public key from Phase 0
            # This proves the response came from legitimate MCC
            message_to_verify = TS_MCC_bytes + RN_MCC + mcc_id.encode('utf-8') + c1_bytes + c2_bytes
            msg_hash = crypto.hash_to_int(message_to_verify)
            
            if not crypto.elgamal_verify(msg_hash, (sig_r, sig_s), self.mcc_public_key):
                print(f"[{self.drone_id}] Phase 1B: MCC signature verification FAILED")
                print(f"[{self.drone_id}] Aborting - MCC authentication failed")
                return None
            
            print(f"[{self.drone_id}] Phase 1B: MCC signature verified ✓")
            
            # Decrypt ciphertext
            K_Di_MCC_received_int = crypto.elgamal_decrypt((c1, c2), 
                                                          self.drone_private_key, 
                                                          self.p)
            K_Di_MCC_received = crypto.int_to_bytes(K_Di_MCC_received_int, 32)
            
            # Verify K matches what we sent
            if K_Di_MCC_received != auth_data['K_Di_MCC']:
                print(f"[{self.drone_id}] Phase 1B: Key mismatch!")
                return None
            
            print(f"[DRONE] MCC signature valid", flush=True)
            print(f"[{self.drone_id}] Phase 1B: MCC response verified ✓")
            
            return {
                'TS_MCC': TS_MCC,
                'TS_MCC_bytes': TS_MCC_bytes,
                'RN_MCC': RN_MCC
            }
            
        except Exception as e:
            print(f"[{self.drone_id}] Phase 1B Error: {e}")
            import traceback
            traceback.print_exc()
            return None

    def phase2_send_confirmation(self, auth_data: dict, mcc_data: dict) -> bool:
        """Phase 2: Derive session key and send confirmation."""
        try:
            # Derive session key
            self.session_key = crypto.derive_session_key(
                auth_data['K_Di_MCC'],
                auth_data['TS_i_bytes'],
                mcc_data['TS_MCC_bytes'],
                auth_data['RN_i'],
                mcc_data['RN_MCC']
            )
            print(f"[DRONE] Session key derived", flush=True)
            
            # Generate final timestamp
            TS_final = int(time.time())
            TS_final_bytes = struct.pack('!Q', TS_final)
            
            # Compute HMAC
            drone_id_bytes = self.drone_id.encode('utf-8')
            hmac_data = drone_id_bytes + TS_final_bytes
            hmac_tag = crypto.compute_hmac(self.session_key, hmac_data)
            
            # Send OPCODE 40 with HMAC
            packet = struct.pack('!B', OPCODE_SK_CONFIRM)
            packet += TS_final_bytes
            packet += hmac_tag
            
            self.socket.sendall(packet)
            
            print(f"[{self.drone_id}] Phase 2: Sent session key confirmation")
            
            # Receive response
            response_opcode = struct.unpack('!B', self._recv_exact(1))[0]
            
            if response_opcode == OPCODE_SUCCESS:
                print(f"[{self.drone_id}] Phase 2: Session established ✓")
                print(f"[{self.drone_id}] Authentication complete!")
                return True
            elif response_opcode == OPCODE_ERR_MISMATCH:
                print(f"[{self.drone_id}] Phase 2: MCC rejected session (HMAC mismatch)")
                return False
            else:
                print(f"[{self.drone_id}] Phase 2: Unexpected opcode {response_opcode}")
                return False
            
        except Exception as e:
            print(f"[{self.drone_id}] Phase 2 Error: {e}")
            import traceback
            traceback.print_exc()
            return False

    def phase3_receive_group_key(self) -> bool:
        """
        Phase 3: Receive encrypted group key.
        Note: Opcode already read by caller
        
        Returns:
            True on success, False on failure
        """
        try:
            # Receive IV (opcode already consumed by main loop)
            iv_len = struct.unpack('!H', self._recv_exact(2))[0]
            iv = self._recv_exact(iv_len)
            
            # Receive ciphertext
            ct_len = struct.unpack('!I', self._recv_exact(4))[0]
            ciphertext = self._recv_exact(ct_len)
            
            # Receive HMAC
            hmac_tag = self._recv_exact(32)
            
            # Verify HMAC
            hmac_data = struct.pack('!B', OPCODE_GROUP_KEY) + struct.pack('!H', iv_len) + iv
            hmac_data += struct.pack('!I', ct_len) + ciphertext
            
            if not crypto.verify_hmac(self.session_key, hmac_data, hmac_tag):
                print(f"[{self.drone_id}] Phase 3: HMAC verification failed for group key")
                return False
            
            # Decrypt group key
            self.group_key = crypto.aes_decrypt(self.session_key, iv, ciphertext)
            
            print(f"[{self.drone_id}] Phase 3: Group key received ✓")
            print(f"[DRONE] Received group key", flush=True)
            
            return True
            
        except Exception as e:
            print(f"[{self.drone_id}] Phase 3 (GK) Error: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    def phase3_receive_command(self) -> Optional[str]:
        """
        Phase 3: Receive encrypted broadcast command.
        Note: Opcode already read by caller
        
        Returns:
            Decrypted command string, or None on failure
        """
        try:
            # Receive IV (opcode already consumed by main loop)
            iv_len = struct.unpack('!H', self._recv_exact(2))[0]
            iv = self._recv_exact(iv_len)
            
            # Receive ciphertext
            ct_len = struct.unpack('!I', self._recv_exact(4))[0]
            ciphertext = self._recv_exact(ct_len)
            
            # Receive HMAC
            hmac_tag = self._recv_exact(32)
            
            # Verify HMAC
            hmac_data = struct.pack('!B', OPCODE_GROUP_CMD) + struct.pack('!H', iv_len) + iv
            hmac_data += struct.pack('!I', ct_len) + ciphertext
            
            if not crypto.verify_hmac(self.group_key, hmac_data, hmac_tag):
                print(f"[{self.drone_id}] Phase 3: HMAC verification failed for command")
                return None
            
            # Decrypt command
            command_bytes = crypto.aes_decrypt(self.group_key, iv, ciphertext)
            command = command_bytes.decode('utf-8')
            
            print(f"[{self.drone_id}] Phase 3: Command received: {command}")
            print(f"[DRONE] Command received: {command}", flush=True)
            
            return command
            
        except Exception as e:
            print(f"[{self.drone_id}] Phase 3 (CMD) Error: {e}")
            import traceback
            traceback.print_exc()
            return None

    def run(self):
        """Main execution loop for all protocol phases."""
        try:
            # Load keys
            if not self.load_keys():
                return
            
            # Connect to MCC
            print(f"\n[{self.drone_id}] Connecting to MCC at {self.mcc_host}:{self.mcc_port}...")
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((self.mcc_host, self.mcc_port))
            print(f"[{self.drone_id}] Connected ✓")
            
            # Phase 0: Receive parameters
            print(f"\n{'='*70}")
            print(f"PHASE 0: PARAMETER INITIALIZATION")
            print(f"{'='*70}")
            if not self.phase0_receive_params():
                print(f"[{self.drone_id}] Phase 0 failed")
                return
            
            # Phase 1A: Send authentication request
            print(f"\n{'='*70}")
            print(f"PHASE 1: MUTUAL AUTHENTICATION")
            print(f"{'='*70}")
            auth_data = self.phase1a_send_auth_request()
            if not auth_data:
                print(f"[{self.drone_id}] Phase 1A failed")
                return
            
            # Phase 1B: Receive MCC response
            mcc_data = self.phase1b_receive_mcc_response(auth_data)
            if not mcc_data:
                print(f"[{self.drone_id}] Phase 1B failed")
                return
            
            # Phase 2: Session key confirmation
            print(f"\n{'='*70}")
            print(f"PHASE 2: SESSION KEY CONFIRMATION")
            print(f"{'='*70}")
            if not self.phase2_send_confirmation(auth_data, mcc_data):
                print(f"[{self.drone_id}] Phase 2 failed")
                return
            
            # Phase 3: Wait for group key and commands
            print(f"\n{'='*70}")
            print(f"PHASE 3: WAITING FOR GROUP KEY AND COMMANDS")
            print(f"{'='*70}")
            print(f"[{self.drone_id}] Ready to receive broadcasts...")
            
            while True:
                try:
                    # Peek at next opcode
                    opcode_bytes = self._recv_exact(1)
                    opcode = struct.unpack('!B', opcode_bytes)[0]
                    
                    if opcode == OPCODE_GROUP_KEY:
                        # Receive group key (need to re-receive opcode)
                        # Put it back by creating new receive that includes it
                        if not self.phase3_receive_group_key():
                            break
                    elif opcode == OPCODE_GROUP_CMD:
                        # Receive command
                        command = self.phase3_receive_command()
                        if command:
                            print(f"[{self.drone_id}] Executing: {command}")
                    elif opcode == OPCODE_SHUTDOWN:
                        print(f"[{self.drone_id}] Shutdown signal received")
                        break
                    else:
                        print(f"[{self.drone_id}] Unknown opcode: {opcode}")
                        break
                        
                except Exception as e:
                    print(f"[{self.drone_id}] Connection error: {e}")
                    break
            
            print(f"[{self.drone_id}] Session ended")
            
        except Exception as e:
            print(f"[{self.drone_id}] Error: {e}")
            import traceback
            traceback.print_exc()
        finally:
            if self.socket:
                self.socket.close()
                print(f"[{self.drone_id}] Disconnected")

    def _recv_exact(self, n: int) -> bytes:
        """Receive exactly n bytes from socket."""
        data = b''
        while len(data) < n:
            chunk = self.socket.recv(n - len(data))
            if not chunk:
                raise ConnectionError("Socket closed prematurely")
            data += chunk
        return data


def main():
    """Main entry point for drone client."""
    print("""
╔══════════════════════════════════════════════════════════════════════╗
║                      DRONE CLIENT                                    ║
║     Secure UAV Command and Control System with ElGamal               ║
╚══════════════════════════════════════════════════════════════════════╝
    """)
    
    # Parse command line arguments
    if len(sys.argv) < 2:
        print("Usage: python3 drone.py <DRONE_ID> [MCC_HOST] [MCC_PORT]")
        print("Example: python3 drone.py DRONE-001")
        sys.exit(1)
    
    drone_id = sys.argv[1]
    mcc_host = sys.argv[2] if len(sys.argv) > 2 else '127.0.0.1'
    mcc_port = int(sys.argv[3]) if len(sys.argv) > 3 else 9999
    
    # Create and run drone client
    drone = DroneClient(drone_id, mcc_host, mcc_port)
    drone.run()


if __name__ == "__main__":
    main()
