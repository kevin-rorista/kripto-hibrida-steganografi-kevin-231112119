"""
crypto_utils.py
Utilitas kriptografi untuk tugas Program Kripto Hibrida + Steganografi.

Komponen yang dipakai:
1. AES-GCM untuk enkripsi pesan.
2. RSA-OAEP untuk pengamanan kunci AES.
3. SHA-256 untuk hashing dan penurunan kunci dari Diffie-Hellman.
4. Diffie-Hellman untuk pertukaran kunci sesi.
5. Schnorr untuk tanda tangan digital.

Catatan akademik:
Parameter DH dan Schnorr pada file ini sengaja kecil supaya proses matematika mudah
terlihat di laporan. Untuk sistem nyata, gunakan parameter besar dan library standar.
"""

from __future__ import annotations

import base64
import json
import os
import random
from dataclasses import dataclass
from hashlib import sha256
from typing import Dict, Tuple

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# Parameter kecil untuk kebutuhan demonstrasi perhitungan.
# 2039 adalah prima, 7 adalah primitive root modulo 2039 untuk DH.
DH_P = 2039
DH_G = 7

# Parameter Schnorr: q membagi p-1. Karena 2039 = 2*1019 + 1.
SCHNORR_P = 2039
SCHNORR_Q = 1019
SCHNORR_G = 4  # 4 = 2^2 mod 2039, memiliki orde q = 1019.


def b64_encode(data: bytes) -> str:
    """Mengubah bytes menjadi string base64 agar aman disimpan di JSON."""
    return base64.b64encode(data).decode("ascii")


def b64_decode(data: str) -> bytes:
    """Mengubah string base64 kembali menjadi bytes."""
    return base64.b64decode(data.encode("ascii"))


def canonical_json_bytes(data: Dict) -> bytes:
    """Serialisasi JSON deterministik untuk proses hash/signature."""
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Menghasilkan digest SHA-256 dalam bentuk heksadesimal."""
    return sha256(data).hexdigest()


def sha256_bytes(data: bytes) -> bytes:
    """Menghasilkan digest SHA-256 dalam bentuk bytes."""
    return sha256(data).digest()


@dataclass
class DHExchange:
    p: int
    g: int
    sender_private: int
    receiver_private: int
    sender_public: int
    receiver_public: int
    shared_sender: int
    shared_receiver: int
    aes_key: bytes


def derive_key_from_shared_secret(shared_secret: int) -> bytes:
    """Turunkan kunci AES 256-bit dari shared secret DH menggunakan SHA-256."""
    return sha256_bytes(str(shared_secret).encode("utf-8"))


def generate_diffie_hellman_exchange() -> DHExchange:
    """Membuat simulasi lengkap pertukaran kunci Diffie-Hellman."""
    sender_private = random.SystemRandom().randint(2, DH_P - 2)
    receiver_private = random.SystemRandom().randint(2, DH_P - 2)

    sender_public = pow(DH_G, sender_private, DH_P)
    receiver_public = pow(DH_G, receiver_private, DH_P)

    shared_sender = pow(receiver_public, sender_private, DH_P)
    shared_receiver = pow(sender_public, receiver_private, DH_P)

    if shared_sender != shared_receiver:
        raise ValueError("Diffie-Hellman gagal: shared secret pengirim dan penerima berbeda.")

    aes_key = derive_key_from_shared_secret(shared_sender)
    return DHExchange(
        p=DH_P,
        g=DH_G,
        sender_private=sender_private,
        receiver_private=receiver_private,
        sender_public=sender_public,
        receiver_public=receiver_public,
        shared_sender=shared_sender,
        shared_receiver=shared_receiver,
        aes_key=aes_key,
    )


def derive_dh_key_from_receiver_private(sender_public: int, receiver_private: int, p: int = DH_P) -> Tuple[int, bytes]:
    """Penerima menurunkan shared secret dari public key pengirim dan private key penerima."""
    shared_secret = pow(sender_public, receiver_private, p)
    return shared_secret, derive_key_from_shared_secret(shared_secret)


def aes_gcm_encrypt(plaintext: bytes, key: bytes, aad: bytes = b"") -> Dict[str, str]:
    """Enkripsi plaintext dengan AES-256-GCM."""
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    encrypted = aesgcm.encrypt(nonce, plaintext, aad)
    ciphertext, tag = encrypted[:-16], encrypted[-16:]
    return {
        "mode": "AES-256-GCM",
        "nonce_b64": b64_encode(nonce),
        "ciphertext_b64": b64_encode(ciphertext),
        "tag_b64": b64_encode(tag),
    }


def aes_gcm_decrypt(aes_block: Dict[str, str], key: bytes, aad: bytes = b"") -> bytes:
    """Dekripsi ciphertext AES-256-GCM."""
    nonce = b64_decode(aes_block["nonce_b64"])
    ciphertext = b64_decode(aes_block["ciphertext_b64"])
    tag = b64_decode(aes_block["tag_b64"])
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext + tag, aad)


def generate_rsa_key_pair() -> Tuple[bytes, bytes]:
    """Membuat pasangan kunci RSA 2048-bit dalam format PEM."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def rsa_encrypt_key(public_pem: bytes, aes_key: bytes) -> bytes:
    """Mengenkripsi kunci AES dengan RSA-OAEP."""
    public_key = serialization.load_pem_public_key(public_pem)
    return public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_decrypt_key(private_pem: bytes, encrypted_key: bytes) -> bytes:
    """Mendekripsi kunci AES dengan RSA-OAEP."""
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    return private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


@dataclass
class SchnorrKeyPair:
    p: int
    q: int
    g: int
    private_x: int
    public_y: int


def generate_schnorr_key_pair() -> SchnorrKeyPair:
    """Membuat pasangan kunci Schnorr untuk demonstrasi."""
    x = random.SystemRandom().randint(1, SCHNORR_Q - 1)
    y = pow(SCHNORR_G, x, SCHNORR_P)
    return SchnorrKeyPair(
        p=SCHNORR_P,
        q=SCHNORR_Q,
        g=SCHNORR_G,
        private_x=x,
        public_y=y,
    )


def _hash_to_q(*parts: bytes, q: int = SCHNORR_Q) -> int:
    digest = sha256(b"|".join(parts)).digest()
    return int.from_bytes(digest, "big") % q


def schnorr_sign(message: bytes, key_pair: SchnorrKeyPair) -> Dict[str, int]:
    """Membuat tanda tangan Schnorr untuk message bytes."""
    k = random.SystemRandom().randint(1, key_pair.q - 1)
    r = pow(key_pair.g, k, key_pair.p)
    e = _hash_to_q(str(r).encode("utf-8"), message, q=key_pair.q)
    s = (k + key_pair.private_x * e) % key_pair.q
    return {
        "p": key_pair.p,
        "q": key_pair.q,
        "g": key_pair.g,
        "public_y": key_pair.public_y,
        "e": e,
        "s": s,
        "r_demo": r,
        "k_demo": k,
        "private_x_demo": key_pair.private_x,
    }


def schnorr_verify(message: bytes, signature: Dict[str, int]) -> bool:
    """Verifikasi tanda tangan Schnorr."""
    p = int(signature["p"])
    q = int(signature["q"])
    g = int(signature["g"])
    y = int(signature["public_y"])
    e = int(signature["e"])
    s = int(signature["s"])

    if not (0 <= e < q and 0 <= s < q):
        return False

    # Karena public key y = g^x, verifikasi memakai r' = g^s * y^(-e) mod p.
    y_to_e = pow(y, e, p)
    inverse_y_to_e = pow(y_to_e, -1, p)
    r_recomputed = (pow(g, s, p) * inverse_y_to_e) % p
    e_recomputed = _hash_to_q(str(r_recomputed).encode("utf-8"), message, q=q)
    return e_recomputed == e
