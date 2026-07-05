"""
hybrid_system.py
Alur utama sistem kriptografi hibrida + steganografi.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Optional

from crypto_utils import (
    b64_decode,
    b64_encode,
    canonical_json_bytes,
    derive_dh_key_from_receiver_private,
    generate_diffie_hellman_exchange,
    generate_rsa_key_pair,
    generate_schnorr_key_pair,
    rsa_decrypt_key,
    rsa_encrypt_key,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    schnorr_sign,
    schnorr_verify,
    sha256_hex,
)
from stego_lsb import extract_payload_lsb, hide_payload_lsb


def build_secure_package(plaintext: bytes, student_name: str, student_nim: str) -> Dict:
    """Membuat paket terenkripsi dan bertanda tangan sebelum disisipkan ke gambar."""
    dh = generate_diffie_hellman_exchange()
    receiver_private_pem, receiver_public_pem = generate_rsa_key_pair()
    encrypted_aes_key = rsa_encrypt_key(receiver_public_pem, dh.aes_key)

    aad = f"{student_name}|{student_nim}".encode("utf-8")
    aes_block = aes_gcm_encrypt(plaintext, dh.aes_key, aad=aad)

    # protected_payload adalah data publik yang aman dimasukkan ke gambar stego.
    # Nilai private, shared secret, dan kunci AES tidak ikut disisipkan.
    protected_payload = {
        "student": {
            "name": student_name,
            "nim": student_nim,
        },
        "algorithm_summary": {
            "symmetric": "AES-256-GCM",
            "asymmetric_key_protection": "RSA-2048-OAEP-SHA256",
            "key_exchange": "Diffie-Hellman educational parameter",
            "hash": "SHA-256",
            "signature": "Schnorr educational parameter",
            "steganography": "Modified LSB with 32-bit payload length header",
        },
        "diffie_hellman": {
            "p": dh.p,
            "g": dh.g,
            "sender_public_A": dh.sender_public,
            "receiver_public_B": dh.receiver_public,
        },
        "rsa": {
            "public_key_pem": receiver_public_pem.decode("utf-8"),
            "encrypted_aes_key_b64": b64_encode(encrypted_aes_key),
        },
        "aes": aes_block,
        "hash": {
            "sha256_plaintext_hex": sha256_hex(plaintext),
        },
    }

    payload_hash_hex = sha256_hex(canonical_json_bytes(protected_payload))
    protected_payload["hash"]["sha256_protected_payload_hex"] = payload_hash_hex

    schnorr_key = generate_schnorr_key_pair()
    message_to_sign = sha256_hex(canonical_json_bytes(protected_payload)).encode("utf-8")
    signature_full = schnorr_sign(message_to_sign, schnorr_key)
    signature_public = {
        "algorithm": "Schnorr",
        "p": signature_full["p"],
        "q": signature_full["q"],
        "g": signature_full["g"],
        "public_y": signature_full["public_y"],
        "e": signature_full["e"],
        "s": signature_full["s"],
        "message_signed": "SHA256(canonical protected_payload)",
    }

    package = {
        "protected_payload": protected_payload,
        "signature": signature_public,
    }

    # Data privat dan nilai demo disimpan terpisah untuk laporan/bukti eksekusi.
    package_private = {
        "receiver_private_rsa_pem": receiver_private_pem.decode("utf-8"),
        "receiver_private_dh": dh.receiver_private,
        "sender_private_dh_demo": dh.sender_private,
        "shared_secret_sender_demo": dh.shared_sender,
        "shared_secret_receiver_demo": dh.shared_receiver,
        "aes_key_sha256_hex_demo": dh.aes_key.hex(),
        "schnorr_private_x_demo": signature_full["private_x_demo"],
        "schnorr_k_demo": signature_full["k_demo"],
        "schnorr_r_demo": signature_full["r_demo"],
    }
    package["_private_for_demo_not_embedded_in_real_system"] = package_private
    return package


def remove_private_demo_block(package: Dict) -> Dict:
    """Menghapus blok private agar tidak ikut masuk ke gambar stego."""
    return {
        "protected_payload": package["protected_payload"],
        "signature": package["signature"],
    }


def encrypt_and_hide(
    message_path: str | Path,
    cover_image_path: str | Path,
    stego_image_path: str | Path,
    output_dir: str | Path,
    student_name: str,
    student_nim: str,
) -> Dict:
    """Membaca pesan, mengenkripsi, menandatangani, lalu menyisipkan paket ke gambar."""
    message_path = Path(message_path)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    plaintext = message_path.read_bytes()
    full_package = build_secure_package(plaintext, student_name, student_nim)
    public_package = remove_private_demo_block(full_package)

    public_payload_bytes = json.dumps(public_package, indent=2).encode("utf-8")
    hide_payload_lsb(cover_image_path, stego_image_path, public_payload_bytes)

    private_block = full_package["_private_for_demo_not_embedded_in_real_system"]
    (output_dir / "receiver_private_rsa.pem").write_text(private_block["receiver_private_rsa_pem"], encoding="utf-8")
    (output_dir / "receiver_private_dh.txt").write_text(str(private_block["receiver_private_dh"]), encoding="utf-8")
    (output_dir / "private_demo_values.json").write_text(json.dumps(private_block, indent=2), encoding="utf-8")
    (output_dir / "secure_package_public.json").write_text(json.dumps(public_package, indent=2), encoding="utf-8")

    return {
        "full_package": full_package,
        "public_package": public_package,
        "payload_size_bytes": len(public_payload_bytes),
        "stego_image": str(stego_image_path),
        "receiver_private_rsa": str(output_dir / "receiver_private_rsa.pem"),
        "receiver_private_dh": str(output_dir / "receiver_private_dh.txt"),
        "private_demo_values": str(output_dir / "private_demo_values.json"),
    }


def extract_and_decrypt(
    stego_image_path: str | Path,
    rsa_private_key_path: str | Path,
    output_message_path: str | Path,
    dh_private_path: Optional[str | Path] = None,
) -> Dict:
    """Mengekstrak paket dari gambar stego, memverifikasi signature, lalu mendekripsi pesan."""
    package_bytes = extract_payload_lsb(stego_image_path)
    package = json.loads(package_bytes.decode("utf-8"))

    protected_payload = package["protected_payload"]
    signature = package["signature"]
    message_to_verify = sha256_hex(canonical_json_bytes(protected_payload)).encode("utf-8")
    signature_valid = schnorr_verify(message_to_verify, signature)

    if not signature_valid:
        raise ValueError("Signature Schnorr tidak valid. Dekripsi dihentikan.")

    rsa_private_pem = Path(rsa_private_key_path).read_bytes()
    encrypted_aes_key = b64_decode(protected_payload["rsa"]["encrypted_aes_key_b64"])
    aes_key_from_rsa = rsa_decrypt_key(rsa_private_pem, encrypted_aes_key)

    dh_check = None
    if dh_private_path is not None:
        receiver_private_dh = int(Path(dh_private_path).read_text(encoding="utf-8").strip())
        sender_public = int(protected_payload["diffie_hellman"]["sender_public_A"])
        p = int(protected_payload["diffie_hellman"]["p"])
        shared_secret, aes_key_from_dh = derive_dh_key_from_receiver_private(sender_public, receiver_private_dh, p=p)
        dh_check = {
            "shared_secret_receiver": shared_secret,
            "aes_key_from_dh_equals_rsa_key": aes_key_from_dh == aes_key_from_rsa,
        }

    student_name = protected_payload["student"]["name"]
    student_nim = protected_payload["student"]["nim"]
    aad = f"{student_name}|{student_nim}".encode("utf-8")
    plaintext = aes_gcm_decrypt(protected_payload["aes"], aes_key_from_rsa, aad=aad)

    output_message_path = Path(output_message_path)
    output_message_path.parent.mkdir(parents=True, exist_ok=True)
    output_message_path.write_bytes(plaintext)

    return {
        "signature_valid": signature_valid,
        "dh_check": dh_check,
        "sha256_recovered_plaintext_hex": sha256_hex(plaintext),
        "sha256_original_plaintext_hex": protected_payload["hash"]["sha256_plaintext_hex"],
        "plaintext_matches_hash": sha256_hex(plaintext) == protected_payload["hash"]["sha256_plaintext_hex"],
        "output_message": str(output_message_path),
        "student": protected_payload["student"],
    }
