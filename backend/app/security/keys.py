from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.config import Settings


class KeyRegistry:
    """
    Holds the Ed25519 issuer private key and kid-indexed verification public keys.

    Strictly Ed25519 only — no HMAC or symmetric signing fallback is supported.
    """

    def __init__(self, active_kid: str, private_key: Ed25519PrivateKey, public_keys: dict[str, Ed25519PublicKey]):
        self.active_kid = active_kid
        self._private_key = private_key
        self._public_keys = public_keys

    @property
    def private_key(self) -> Ed25519PrivateKey:
        return self._private_key

    def get_public_key(self, kid: str) -> Ed25519PublicKey | None:
        return self._public_keys.get(kid)

    def public_pem(self, kid: str | None = None) -> str:
        target_kid = kid or self.active_kid
        pub = self._public_keys[target_kid]
        return pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")


def _load_private_pem(pem_text: str) -> Ed25519PrivateKey:
    normalized = pem_text.replace("\\n", "\n").encode("utf-8")
    key = serialization.load_pem_private_key(normalized, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Configured private key is not an Ed25519 key.")
    return key


def _load_public_pem(pem_text: str) -> Ed25519PublicKey:
    normalized = pem_text.replace("\\n", "\n").encode("utf-8")
    key = serialization.load_pem_public_key(normalized)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Configured public key is not an Ed25519 key.")
    return key


def build_key_registry(settings: Settings) -> KeyRegistry:
    """Load Ed25519 keys from env or, in dev/test only, manage a local dev keypair."""
    kid = settings.aegisthra_key_id

    if settings.aegisthra_ed25519_private_key_pem:
        priv = _load_private_pem(settings.aegisthra_ed25519_private_key_pem)
        pub = (
            _load_public_pem(settings.aegisthra_ed25519_public_key_pem)
            if settings.aegisthra_ed25519_public_key_pem
            else priv.public_key()
        )
        return KeyRegistry(active_kid=kid, private_key=priv, public_keys={kid: pub})

    if settings.aegisthra_env == "production":
        raise RuntimeError("AEGISTHRA_ED25519_PRIVATE_KEY_PEM is required in production.")

    if settings.aegisthra_env == "development":
        dev_key_path = Path(".dev_ed25519.pem")
        if dev_key_path.exists():
            priv = _load_private_pem(dev_key_path.read_text(encoding="utf-8"))
        else:
            priv = Ed25519PrivateKey.generate()
            pem_bytes = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            dev_key_path.write_bytes(pem_bytes)
        return KeyRegistry(active_kid=kid, private_key=priv, public_keys={kid: priv.public_key()})

    priv = Ed25519PrivateKey.generate()
    return KeyRegistry(active_kid=kid, private_key=priv, public_keys={kid: priv.public_key()})
