"""
ZeroAttack – Security Encryption Module

Encrypts sensitive payload data before storing in MySQL.
Provides authorized decryption for forensics.

Architectural Flow:

Plain Security Data
        │
        ▼
[Encryption Module]
AES-256-GCM / Authenticated IV + Tag
        │
        ▼
[Encrypted Database Record]
encrypted_payload
        │
        ▼
[Authorized Decryption]
ADMIN / SECURITY ANALYST
"""

import base64
import os
import json
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class SecurityEncryptionService:

    def __init__(self, raw_key: str = None):
        """
        Initializes AES-GCM engine with a 256-bit (32 byte) key.
        """

        if raw_key:

            # Convert provided key to bytes
            key_bytes = raw_key.encode("utf-8")

            # Ensure key is exactly 32 bytes
            if len(key_bytes) < 32:

                key_bytes = key_bytes.ljust(
                    32,
                    b"#"
                )

            else:

                key_bytes = key_bytes[:32]

            self.key = key_bytes

        else:

            # Deterministic demo key
            self.key = b"ZeroAttack2026SecureKey32Bytes!!"

        # Initialize AES-256-GCM
        self.aesgcm = AESGCM(self.key)

    # ========================================================
    # ENCRYPT PAYLOAD
    # ========================================================

    def encrypt_payload(self, data: Any) -> str:
        """
        Encrypts a dictionary or string.

        Format:

        BASE64(
            nonce +
            ciphertext +
            authentication_tag
        )
        """

        if not data:
            return ""

        # Convert dictionary/object to JSON
        if not isinstance(data, str):

            plaintext = json.dumps(
                data,
                ensure_ascii=False
            )

        else:

            plaintext = data

        # AES-GCM uses a 96-bit nonce
        nonce = os.urandom(12)

        # Encrypt data
        ciphertext = self.aesgcm.encrypt(
            nonce,
            plaintext.encode("utf-8"),
            None
        )

        # Combine nonce + ciphertext + authentication tag
        packed = nonce + ciphertext

        # Convert to Base64 for database storage
        return base64.b64encode(
            packed
        ).decode("utf-8")

    # ========================================================
    # DECRYPT PAYLOAD
    # ========================================================

    def decrypt_payload(
        self,
        encrypted_str: str
    ) -> str:
        """
        Decrypts Base64 encoded AES-GCM ciphertext.
        """

        if not encrypted_str:
            return ""

        try:

            # Decode Base64
            packed = base64.b64decode(
                encrypted_str.encode("utf-8")
            )

            # Minimum nonce length
            if len(packed) < 12:

                raise ValueError(
                    "Corrupt ciphertext: "
                    "Insufficient payload length"
                )

            # Extract nonce
            nonce = packed[:12]

            # Extract encrypted data + authentication tag
            ciphertext = packed[12:]

            # Decrypt
            decrypted_bytes = self.aesgcm.decrypt(
                nonce,
                ciphertext,
                None
            )

            return decrypted_bytes.decode(
                "utf-8"
            )

        except Exception as e:

            return (
                "[DECRYPTION_ERROR: "
                "Integrity verification failed "
                "or key mismatch - "
                f"{str(e)}]"
            )

    # ========================================================
    # CRYPTOGRAPHIC METADATA
    # ========================================================

    def export_cipher_metadata(self) -> dict:
        """
        Returns non-sensitive cryptographic metadata.
        """

        return {

            "algorithm":
                "AES-256-GCM (Authenticated Encryption)",

            "key_length_bits":
                256,

            "nonce_length_bits":
                96,

            "integrity_mechanism":
                "Galois Counter Tag (128-bit MAC)",

            "storage_format":
                "Base64(Nonce || Ciphertext || AuthTag)"
        }