#!/usr/bin/env python3
"""
Mission Control Center (MCC) Server
Concurrent server managing multiple drone connections.

Architecture:
- Main thread: TCP listener + CLI interface
- Worker threads: Handle individual drone connections (Phases 0-2)
- Thread-safe fleet registry for authenticated drones
"""

import socket
import threading
import struct
import time
import sys
from typing import Dict, Tuple, Optional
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

MINIMUM_SECURITY_LEVEL = 2048  # Minimum bit length for prime p
TIMESTAMP_TOLERANCE = 300      # 5 minutes tolerance for timestamp validation
NONCE_SIZE = 32               # 32 bytes = 256 bits


class MCCServer:
    """
    Mission Control Center Server
    
    Manages:
    - Cryptographic parameters (p, g, SL)
    - MCC key pair
    - Fleet registry (authenticated drones)
    - Concurrent drone connections
    """
    
    def __init__(self, host: str = '127.0.0.1', port: int = 9999, 
                 security_level: int = 2048):
        """Initialize MCC Server with cryptographic parameters and key generation."""
        self.host = host
        self.port = port
        self.security_level = security_level
        
        print(f"[MCC] Initializing Mission Control Center...")
        print(f"[MCC] Security Level: {security_level} bits")
        
        # Generate global cryptographic parameters
        print(f"[MCC] Generating {security_level}-bit prime p...")
        self.p = crypto.generate_large_prime(security_level)
        print(f"[MCC] Prime p generated: {self.p.bit_length()} bits")
        
        print(f"[MCC] Finding generator g...")
        self.g = crypto.find_generator(self.p)
        print(f"[MCC] Generator g: {self.g}")
        
        # Generate MCC key pair
        print(f"[MCC] Generating MCC ElGamal key pair...")
        self.mcc_public_key, self.mcc_private_key = crypto.elgamal_keygen(self.p, self.g)
        print(f"[MCC] Public key y: {self.mcc_public_key[2]}")
        
        # MCC identity
        self.mcc_id = "MCC-001"
        
        # Fleet registry: {drone_id: {socket, session_key, timestamp, address}}
        self.fleet_registry: Dict[str, dict] = {}
        self.registry_lock = threading.Lock()
        
        # Blocked drone IDs (failed authentication)
        self.blocked_ids = set()
        self.blocked_lock = threading.Lock()
        
        # Load drone public keys (simulated - in real system, use PKI)
        self.drone_public_keys = self._load_drone_public_keys()
        
        # Server socket
        self.server_socket = None
        self.running = False
        
        print(f"[MCC] Initialization complete!")
        print("=" * 70)
    
    def _load_drone_public_keys(self) -> Dict[str, Tuple[int, int, int]]:
        """
        Load public keys for authorized drones.
        Generates matching key pairs and saves private keys for drones to load.
        """
        # Simulated PKI: Generate matching key pairs
        drone_keys = {}
        
        print("[MCC] Generating drone key pairs (simulated PKI)...")
        
        # Generate keys for DRONE-001, DRONE-002, DRONE-003
        for i in range(1, 4):
            drone_id = f"DRONE-{i:03d}"
            
            # Generate MATCHING key pair
            pub_key, priv_key = crypto.elgamal_keygen(self.p, self.g)
            
            # Save private key for drone to load (simulating secure distribution)
            keyfile = f"{drone_id}_privkey.txt"
            with open(keyfile, 'w') as f:
                f.write(str(priv_key))
            
            # Store public key for signature verification
            drone_keys[drone_id] = pub_key
            print(f"[MCC] Generated keys for {drone_id} → {keyfile}")
        
        print(f"[MCC] Loaded {len(drone_keys)} authorized drone public keys")
        return drone_keys
    
    def phase0_send_params(self, client_socket: socket.socket) -> bool:
        """
        Phase 0: Send cryptographic parameters to drone.
        Includes signature over (p, g, y, SL, timestamp, id) to prevent tampering.
        """
        try:
            timestamp = int(time.time())
            
            # Convert parameters to bytes
            p_bytes = crypto.int_to_bytes(self.p, (self.p.bit_length() + 7) // 8)
            g_bytes = crypto.int_to_bytes(self.g, (self.g.bit_length() + 7) // 8)
            mcc_y = self.mcc_public_key[2]
            mcc_y_bytes = crypto.int_to_bytes(mcc_y, len(p_bytes))
            ts_bytes = struct.pack('!Q', timestamp)  # 8-byte timestamp
            id_bytes = self.mcc_id.encode('utf-8')
            
            # Create message to sign: p || g || y || SL || timestamp || id
            # CRITICAL: Include MCC public key in signature to prevent MITM
            message_to_sign = (p_bytes + g_bytes + mcc_y_bytes +
                             struct.pack('!I', self.security_level) + 
                             ts_bytes + id_bytes)
            
            # Sign the message
            msg_hash = crypto.hash_to_int(message_to_sign)
            signature = crypto.elgamal_sign(msg_hash, self.mcc_private_key, 
                                          self.p, self.g)
            
            sig_r_bytes = crypto.int_to_bytes(signature[0], len(p_bytes))
            sig_s_bytes = crypto.int_to_bytes(signature[1], len(p_bytes))
            
            # Build packet: OPCODE | SL | p | g | y | timestamp | MCC_ID | signature
            packet = struct.pack('!B', OPCODE_PARAM_INIT)  # Opcode
            packet += struct.pack('!I', self.security_level)  # SL
            packet += struct.pack('!I', len(p_bytes))  # p_len
            packet += p_bytes
            packet += struct.pack('!I', len(g_bytes))  # g_len
            packet += g_bytes
            packet += struct.pack('!I', len(mcc_y_bytes))  # y_len
            packet += mcc_y_bytes
            packet += ts_bytes
            packet += struct.pack('!I', len(id_bytes))  # id_len
            packet += id_bytes
            packet += sig_r_bytes
            packet += sig_s_bytes
            
            # Send packet
            client_socket.sendall(packet)
            
            print(f"[MCC] Phase 0: Sent parameters (SL={self.security_level}, "
                  f"p={self.p.bit_length()} bits)")
            print("[MCC] Sent Phase 0 params", flush=True)
            
            return True
            
        except ConnectionError:
            # Client disconnected - normal, don't print errors
            return False
        except Exception as e:
            print(f"[MCC] Phase 0 Error: {e}")
            return False
    
    def phase1a_receive_auth(self, client_socket: socket.socket) -> Optional[dict]:
        """
        Phase 1A: Receive and validate drone authentication request.
        Verifies timestamp freshness, signature, and decrypts shared secret K.
        """
        try:
            # Receive opcode
            opcode = struct.unpack('!B', self._recv_exact(client_socket, 1))[0]
            if opcode != OPCODE_AUTH_REQ:
                print(f"[MCC] Phase 1A: Invalid opcode {opcode}")
                return None
            
            # Receive timestamp
            ts_bytes = self._recv_exact(client_socket, 8)
            ts_i = struct.unpack('!Q', ts_bytes)[0]
            
            # Check timestamp freshness
            current_time = int(time.time())
            if abs(current_time - ts_i) > TIMESTAMP_TOLERANCE:
                print(f"[MCC] Phase 1A: Timestamp too old (diff={abs(current_time - ts_i)}s)")
                return None
            
            # Receive nonce
            rn_i = self._recv_exact(client_socket, NONCE_SIZE)
            
            # Receive drone ID
            id_len = struct.unpack('!I', self._recv_exact(client_socket, 4))[0]
            drone_id = self._recv_exact(client_socket, id_len).decode('utf-8')
            
            # Check if drone is blocked
            with self.blocked_lock:
                if drone_id in self.blocked_ids:
                    print(f"[MCC] Phase 1A: Drone {drone_id} is blocked")
                    return None
            
            # Check if drone is authorized
            if drone_id not in self.drone_public_keys:
                print(f"[MCC] Phase 1A: Unauthorized drone {drone_id}")
                return None
            
            # Receive ciphertext (c1, c2)
            c1_len = struct.unpack('!I', self._recv_exact(client_socket, 4))[0]
            c1_bytes = self._recv_exact(client_socket, c1_len)
            c1 = crypto.bytes_to_int(c1_bytes)
            
            c2_len = struct.unpack('!I', self._recv_exact(client_socket, 4))[0]
            c2_bytes = self._recv_exact(client_socket, c2_len)
            c2 = crypto.bytes_to_int(c2_bytes)
            
            # Receive signature
            p_bytes_len = (self.p.bit_length() + 7) // 8
            sig_r_bytes = self._recv_exact(client_socket, p_bytes_len)
            sig_s_bytes = self._recv_exact(client_socket, p_bytes_len)
            
            sig_r = crypto.bytes_to_int(sig_r_bytes)
            sig_s = crypto.bytes_to_int(sig_s_bytes)
            
            # Verify signature
            message_to_verify = ts_bytes + rn_i + drone_id.encode('utf-8') + c1_bytes + c2_bytes
            msg_hash = crypto.hash_to_int(message_to_verify)
            
            drone_pub_key = self.drone_public_keys[drone_id]
            if not crypto.elgamal_verify(msg_hash, (sig_r, sig_s), drone_pub_key):
                print(f"[MCC] Phase 1A: Signature verification failed for {drone_id}")
                return None
            
            print(f"[MCC] Signature verified", flush=True)
            
            # Decrypt ciphertext to obtain K_Di,MCC
            K_Di_MCC_int = crypto.elgamal_decrypt((c1, c2), self.mcc_private_key, self.p)
            K_Di_MCC = crypto.int_to_bytes(K_Di_MCC_int, 32)  # 256 bits = 32 bytes
            
            print(f"[MCC] Decrypted KDi,MCC", flush=True)
            print(f"[MCC] Phase 1A: Authenticated request from {drone_id}")
            print(f"[MCC] AUTH_REQ received from {drone_id}", flush=True)
            
            return {
                'drone_id': drone_id,
                'ts_i': ts_i,
                'ts_i_bytes': ts_bytes,
                'rn_i': rn_i,
                'K_Di_MCC': K_Di_MCC,
                'drone_pub_key': drone_pub_key
            }
            
        except ConnectionError:
            # Client disconnected - this is normal, don't print errors
            raise  # Re-raise to be handled by connection handler
        except Exception as e:
            print(f"[MCC] Phase 1A Error: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def phase1b_send_response(self, client_socket: socket.socket, 
                              auth_data: dict) -> Optional[dict]:
        """
        Phase 1B: Send MCC authentication response.
        Re-encrypts K with drone's public key and signs the message.
        """
        try:
            ts_mcc = int(time.time())
            rn_mcc = crypto.secrets.token_bytes(NONCE_SIZE)
            
            # Re-encrypt K_Di,MCC using drone's public key
            K_Di_MCC_int = crypto.bytes_to_int(auth_data['K_Di_MCC'])
            c1, c2 = crypto.elgamal_encrypt(K_Di_MCC_int, auth_data['drone_pub_key'])
            
            # Convert to bytes
            p_bytes_len = (self.p.bit_length() + 7) // 8
            c1_bytes = crypto.int_to_bytes(c1, p_bytes_len)
            c2_bytes = crypto.int_to_bytes(c2, p_bytes_len)
            ts_mcc_bytes = struct.pack('!Q', ts_mcc)
            id_bytes = self.mcc_id.encode('utf-8')
            
            # Create message to sign
            message_to_sign = ts_mcc_bytes + rn_mcc + id_bytes + c1_bytes + c2_bytes
            msg_hash = crypto.hash_to_int(message_to_sign)
            
            # Sign message
            signature = crypto.elgamal_sign(msg_hash, self.mcc_private_key, self.p, self.g)
            sig_r_bytes = crypto.int_to_bytes(signature[0], p_bytes_len)
            sig_s_bytes = crypto.int_to_bytes(signature[1], p_bytes_len)
            
            # Build packet
            packet = struct.pack('!B', OPCODE_AUTH_RES)
            packet += ts_mcc_bytes
            packet += rn_mcc
            packet += struct.pack('!I', len(id_bytes))
            packet += id_bytes
            packet += struct.pack('!I', len(c1_bytes))
            packet += c1_bytes
            packet += struct.pack('!I', len(c2_bytes))
            packet += c2_bytes
            packet += sig_r_bytes
            packet += sig_s_bytes
            
            # Send packet
            client_socket.sendall(packet)
            
            print(f"[MCC] Phase 1B: Sent response to {auth_data['drone_id']}")
            
            return {
                'ts_mcc': ts_mcc,
                'ts_mcc_bytes': ts_mcc_bytes,
                'rn_mcc': rn_mcc
            }
            
        except ConnectionError:
            # Client disconnected - normal, don't print errors
            raise  # Re-raise to be handled by connection handler
        except Exception as e:
            print(f"[MCC] Phase 1B Error: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def phase2_confirm_session_key(self, client_socket: socket.socket, 
                                   auth_data: dict, mcc_data: dict) -> bool:
        """
        Phase 2: Derive session key and verify drone's HMAC confirmation.
        SK = SHA256(K || TS_i || TS_MCC || RN_i || RN_MCC)
        """
        try:
            # Derive session key
            session_key = crypto.derive_session_key(
                auth_data['K_Di_MCC'],
                auth_data['ts_i_bytes'],
                mcc_data['ts_mcc_bytes'],
                auth_data['rn_i'],
                mcc_data['rn_mcc']
            )
            print("[MCC] Session key derived", flush=True)
            
            # Receive OPCODE 40 confirmation
            opcode = struct.unpack('!B', self._recv_exact(client_socket, 1))[0]
            if opcode != OPCODE_SK_CONFIRM:
                print(f"[MCC] Phase 2: Invalid opcode {opcode}")
                self._send_opcode(client_socket, OPCODE_ERR_MISMATCH)
                return False
            
            # Receive timestamp and HMAC
            ts_final_bytes = self._recv_exact(client_socket, 8)
            hmac_tag = self._recv_exact(client_socket, 32)  # SHA256 produces 32 bytes
            
            # Verify HMAC
            drone_id_bytes = auth_data['drone_id'].encode('utf-8')
            expected_data = drone_id_bytes + ts_final_bytes
            
            if not crypto.verify_hmac(session_key, expected_data, hmac_tag):
                print(f"[MCC] Phase 2: HMAC verification failed for {auth_data['drone_id']}")
                self._send_opcode(client_socket, OPCODE_ERR_MISMATCH)
                
                # Block this drone ID
                with self.blocked_lock:
                    self.blocked_ids.add(auth_data['drone_id'])
                
                return False
            
            # Register drone in fleet
            with self.registry_lock:
                self.fleet_registry[auth_data['drone_id']] = {
                    'socket': client_socket,
                    'session_key': session_key,
                    'timestamp': int(time.time()),
                    'address': client_socket.getpeername()
                }
            
            # Send success
            self._send_opcode(client_socket, OPCODE_SUCCESS)
            
            print(f"[MCC] Phase 2: Session established with {auth_data['drone_id']}")
            print(f"[MCC] Fleet size: {len(self.fleet_registry)}")
            
            return True
            
        except ConnectionError:
            # Client disconnected - normal, don't print errors
            raise  # Re-raise to be handled by connection handler
        except Exception as e:
            print(f"[MCC] Phase 2 Error: {e}")
            import traceback
            traceback.print_exc()
            self._send_opcode(client_socket, OPCODE_ERR_MISMATCH)
            return False
    
    def phase3_distribute_group_key(self, command: str):
        """
        Phase 3: Derive group key from all session keys and broadcast command.
        GK = SHA256(SK_D1 || SK_D2 || ... || SK_Dn || KR_MCC)
        """
        with self.registry_lock:
            if not self.fleet_registry:
                print("[MCC] Phase 3: No drones in fleet")
                return
            
            # Collect all session keys
            session_keys = [drone['session_key'] for drone in self.fleet_registry.values()]
            
            # Derive group key
            group_key = crypto.derive_group_key(session_keys, self.mcc_private_key)
            
            print(f"[MCC] Group key generated", flush=True)
            print(f"[MCC] Phase 3: Group key generated for {len(session_keys)} drones")
            print(f"[MCC] Sent GK to {len(session_keys)} drones", flush=True)
            
            # Distribute group key to each drone
            for drone_id, drone_data in self.fleet_registry.items():
                try:
                    self._send_group_key(drone_data['socket'], group_key, 
                                       drone_data['session_key'], drone_id)
                except Exception as e:
                    print(f"[MCC] Phase 3: Failed to send GK to {drone_id}: {e}")
            
            # Broadcast command
            print(f"[MCC] Phase 3: Broadcasting command: {command}")
            for drone_id, drone_data in self.fleet_registry.items():
                try:
                    self._send_broadcast_command(drone_data['socket'], command, 
                                                group_key, drone_id)
                except Exception as e:
                    print(f"[MCC] Phase 3: Failed to send command to {drone_id}: {e}")
    
    def _send_group_key(self, sock: socket.socket, group_key: bytes, 
                       session_key: bytes, drone_id: str):
        """Send OPCODE 70: AES-encrypted group key with HMAC."""
        # Encrypt group key with drone's session key
        iv, ciphertext = crypto.aes_encrypt(session_key, group_key)
        
        # Compute HMAC (must match drone's HMAC computation format)
        hmac_data = struct.pack('!B', OPCODE_GROUP_KEY)
        hmac_data += struct.pack('!H', len(iv)) + iv
        hmac_data += struct.pack('!I', len(ciphertext)) + ciphertext
        hmac_tag = crypto.compute_hmac(session_key, hmac_data)
        
        # Build packet
        packet = struct.pack('!B', OPCODE_GROUP_KEY)
        packet += struct.pack('!H', len(iv))
        packet += iv
        packet += struct.pack('!I', len(ciphertext))
        packet += ciphertext
        packet += hmac_tag
        
        sock.sendall(packet)
        print(f"[MCC] Phase 3: Sent group key to {drone_id}")
    
    def _send_broadcast_command(self, sock: socket.socket, command: str, 
                               group_key: bytes, drone_id: str):
        """Send OPCODE 80: AES-encrypted broadcast command with HMAC."""
        command_bytes = command.encode('utf-8')
        
        # Encrypt command with group key
        iv, ciphertext = crypto.aes_encrypt(group_key, command_bytes)
        
        # Compute HMAC (must match drone's HMAC computation format)
        hmac_data = struct.pack('!B', OPCODE_GROUP_CMD)
        hmac_data += struct.pack('!H', len(iv)) + iv
        hmac_data += struct.pack('!I', len(ciphertext)) + ciphertext
        hmac_tag = crypto.compute_hmac(group_key, hmac_data)
        
        # Build packet
        packet = struct.pack('!B', OPCODE_GROUP_CMD)
        packet += struct.pack('!H', len(iv))
        packet += iv
        packet += struct.pack('!I', len(ciphertext))
        packet += ciphertext
        packet += hmac_tag
        
        sock.sendall(packet)
        print(f"[MCC] Phase 3: Sent command to {drone_id}")
    
    def handle_drone_connection(self, client_socket: socket.socket, address: tuple):
        """
        Handle complete protocol with one drone (Phases 0-2).
        Keeps connection open for Phase 3 broadcasts.
        """
        print(f"\n[MCC] New connection from {address}")
        
        try:
            # Phase 0: Send parameters
            if not self.phase0_send_params(client_socket):
                return
            
            # Phase 1A: Receive drone authentication
            auth_data = self.phase1a_receive_auth(client_socket)
            if not auth_data:
                return
            
            # Phase 1B: Send MCC response
            mcc_data = self.phase1b_send_response(client_socket, auth_data)
            if not mcc_data:
                return
            
            # Phase 2: Confirm session key
            if not self.phase2_confirm_session_key(client_socket, auth_data, mcc_data):
                return
            
            # Keep connection open for Phase 3 broadcasts
            # (handled by CLI commands)
            print(f"[MCC] {auth_data['drone_id']} connection maintained for broadcasts")
            
        except ConnectionError as e:
            # Client disconnected (normal for attack demos or network issues)
            print(f"[MCC] Client disconnected: {address}")
        except Exception as e:
            print(f"[MCC] Connection handler error: {type(e).__name__}: {e}")
        finally:
            # Don't close socket here - keep it open for broadcasts
            pass
    
    def _recv_exact(self, sock: socket.socket, n: int) -> bytes:
        """Receive exactly n bytes from socket."""
        data = b''
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                raise ConnectionError("Socket closed prematurely")
            data += chunk
        return data
    
    def _send_opcode(self, sock: socket.socket, opcode: int):
        """Send single opcode."""
        sock.sendall(struct.pack('!B', opcode))
    
    def start_server(self):
        """Start MCC server listener and CLI interface."""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)
        self.running = True
        
        print(f"\n[MCC] Server listening on {self.host}:{self.port}")
        print("[MCC] Ready to accept drone connections")
        print("=" * 70)
        
        # Start listener thread
        listener_thread = threading.Thread(target=self._accept_connections, daemon=True)
        listener_thread.start()
        
        # Start CLI in main thread
        self.cli_interface()
    
    def _accept_connections(self):
        """Accept incoming drone connections in separate thread."""
        while self.running:
            try:
                client_socket, address = self.server_socket.accept()
                # Handle each drone in a new thread
                handler_thread = threading.Thread(
                    target=self.handle_drone_connection,
                    args=(client_socket, address),
                    daemon=True
                )
                handler_thread.start()
            except Exception as e:
                if self.running:
                    print(f"[MCC] Accept error: {e}")
    
    def cli_interface(self):
        """Command line interface for MCC operator: list, broadcast, shutdown."""
        print("\n" + "=" * 70)
        print("MCC COMMAND LINE INTERFACE")
        print("=" * 70)
        print("Commands:")
        print("  list              - Show authenticated drones")
        print("  broadcast <cmd>   - Send command to fleet")
        print("  shutdown          - Close server")
        print("=" * 70)
        
        while self.running:
            try:
                cmd = input("\nMCC> ").strip()
                
                if not cmd:
                    continue
                
                if cmd == "list":
                    self._cmd_list()
                elif cmd.startswith("broadcast "):
                    command = cmd[10:].strip()
                    if command:
                        self._cmd_broadcast(command)
                    else:
                        print("[MCC] Usage: broadcast <command>")
                elif cmd == "shutdown":
                    self._cmd_shutdown()
                    break
                else:
                    print("[MCC] Unknown command. Use: list, broadcast <cmd>, shutdown")
                    
            except KeyboardInterrupt:
                print("\n[MCC] Interrupted. Use 'shutdown' to exit cleanly.")
            except Exception as e:
                print(f"[MCC] CLI Error: {e}")
    
    def _cmd_list(self):
        """List all authenticated drones."""
        with self.registry_lock:
            if not self.fleet_registry:
                print("[MCC] No drones connected")
                return
            
            print(f"\n{'='*70}")
            print(f"AUTHENTICATED DRONES ({len(self.fleet_registry)})")
            print(f"{'='*70}")
            print(f"{'Drone ID':<15} {'Address':<25} {'Auth Time (IST)':<25}")
            print(f"{'-'*70}")
            
            for drone_id, data in self.fleet_registry.items():
                # Convert UTC to IST (UTC + 5:30)
                from datetime import datetime, timedelta, timezone
                utc_time = datetime.fromtimestamp(data['timestamp'], timezone.utc)
                ist_time = utc_time + timedelta(hours=5, minutes=30)
                auth_time = ist_time.strftime('%Y-%m-%d %H:%M:%S IST')
                print(f"{drone_id:<15} {str(data['address']):<25} {auth_time:<25}")
            
            print(f"{'='*70}")
    
    def _cmd_broadcast(self, command: str):
        """Broadcast command to all drones."""
        print(f"[MCC] Initiating broadcast: {command}")
        self.phase3_distribute_group_key(command)
        print(f"[MCC] Broadcast complete")
    
    def _cmd_shutdown(self):
        """Shutdown MCC server."""
        print("[MCC] Shutting down...")
        
        # Send OPCODE 90 to all drones
        with self.registry_lock:
            for drone_id, data in self.fleet_registry.items():
                try:
                    self._send_opcode(data['socket'], OPCODE_SHUTDOWN)
                    data['socket'].close()
                    print(f"[MCC] Closed connection to {drone_id}")
                except:
                    pass
            
            self.fleet_registry.clear()
        
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        
        print("[MCC] Shutdown complete")


def main():
    """Main entry point for MCC server."""
    print("""
╔══════════════════════════════════════════════════════════════════════╗
║           MISSION CONTROL CENTER (MCC) SERVER                        ║
║     Secure UAV Command and Control System with ElGamal               ║
╚══════════════════════════════════════════════════════════════════════╝
    """)
    
    # Parse command line arguments
    host = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 9999
    security_level = int(sys.argv[3]) if len(sys.argv) > 3 else 2048
    
    # Create and start MCC server
    mcc = MCCServer(host, port, security_level)
    mcc.start_server()


if __name__ == "__main__":
    main()
