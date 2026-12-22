"""Encrypt and decrypt Falcon API client secrets at rest.

Deprecated module name — use integration_crypto.
"""

from .integration_crypto import decrypt_secret, encrypt_secret, mask_client_id

__all__ = ["encrypt_secret", "decrypt_secret", "mask_client_id"]
