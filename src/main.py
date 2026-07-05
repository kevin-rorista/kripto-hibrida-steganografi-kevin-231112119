"""
main.py
CLI utama Program Kripto Hibrida + Steganografi.

Contoh:
  python src/main.py demo
  python src/main.py encrypt --message input/pesan.txt --cover assets/cover.png --outdir output
  python src/main.py decrypt --stego output/stego_image.png --rsa-private output/receiver_private_rsa.pem --dh-private output/receiver_private_dh.txt
"""

from __future__ import annotations

import argparse
from pathlib import Path

from generate_cover import generate_cover
from hybrid_system import encrypt_and_hide, extract_and_decrypt


DEFAULT_NAME = "Kevin Rorista Kaban"
DEFAULT_NIM = "231112119"


def project_root() -> Path:
    return Path(__file__).resolve().parents[1]


def run_demo() -> None:
    root = project_root()
    input_dir = root / "input"
    assets_dir = root / "assets"
    output_dir = root / "output"
    input_dir.mkdir(exist_ok=True)
    assets_dir.mkdir(exist_ok=True)
    output_dir.mkdir(exist_ok=True)

    message_path = input_dir / "pesan.txt"
    if not message_path.exists():
        message_path.write_text(
            "Tugas Program Kripto Hibrida + Steganografi\n"
            "Nama: Kevin Rorista Kaban\n"
            "NIM: 231112119\n"
            "Isi pesan rahasia ini dienkripsi dengan AES, kunci diamankan dengan RSA, "
            "ditandatangani Schnorr, menggunakan SHA-256, pertukaran kunci Diffie-Hellman, "
            "dan disisipkan ke citra menggunakan modifikasi LSB.\n",
            encoding="utf-8",
        )

    cover_path = assets_dir / "cover.png"
    if not cover_path.exists():
        generate_cover(cover_path)

    stego_path = output_dir / "stego_image.png"
    recovered_path = output_dir / "recovered_message.txt"

    print("=== PROGRAM KRIPTO HIBRIDA + STEGANOGRAFI ===")
    print(f"Nama : {DEFAULT_NAME}")
    print(f"NIM  : {DEFAULT_NIM}")
    print("\n[1] Enkripsi + tanda tangan + steganografi")

    encryption_result = encrypt_and_hide(
        message_path=message_path,
        cover_image_path=cover_path,
        stego_image_path=stego_path,
        output_dir=output_dir,
        student_name=DEFAULT_NAME,
        student_nim=DEFAULT_NIM,
    )

    package = encryption_result["public_package"]
    protected = package["protected_payload"]
    signature = package["signature"]

    print(f"Input pesan                 : {message_path}")
    print(f"Cover image                 : {cover_path}")
    print(f"Output stego image          : {stego_path}")
    print(f"Ukuran payload stego        : {encryption_result['payload_size_bytes']} bytes")
    print("\nParameter Diffie-Hellman:")
    print(f"p = {protected['diffie_hellman']['p']}")
    print(f"g = {protected['diffie_hellman']['g']}")
    print(f"A = g^a mod p = {protected['diffie_hellman']['sender_public_A']}")
    print(f"B = g^b mod p = {protected['diffie_hellman']['receiver_public_B']}")
    private_demo = encryption_result['full_package']['_private_for_demo_not_embedded_in_real_system']
    print(f"a private pengirim       = {private_demo['sender_private_dh_demo']}")
    print(f"b private penerima       = {private_demo['receiver_private_dh']}")
    print(f"Shared secret pengirim   = {private_demo['shared_secret_sender_demo']}")
    print(f"Shared secret penerima   = {private_demo['shared_secret_receiver_demo']}")
    print(f"AES key SHA256(shared)   = {private_demo['aes_key_sha256_hex_demo']}")
    print("\nHash dan signature:")
    print(f"SHA256 plaintext           = {protected['hash']['sha256_plaintext_hex']}")
    print(f"SHA256 protected payload   = {protected['hash']['sha256_protected_payload_hex']}")
    print(f"Schnorr private x demo    = {private_demo['schnorr_private_x_demo']}")
    print(f"Schnorr nonce k demo      = {private_demo['schnorr_k_demo']}")
    print(f"Schnorr r = g^k mod p     = {private_demo['schnorr_r_demo']}")
    print(f"Schnorr public y          = {signature['public_y']}")
    print(f"Schnorr e                 = {signature['e']}")
    print(f"Schnorr s                 = {signature['s']}")

    print("\n[2] Ekstraksi + verifikasi + dekripsi")
    decryption_result = extract_and_decrypt(
        stego_image_path=stego_path,
        rsa_private_key_path=output_dir / "receiver_private_rsa.pem",
        dh_private_path=output_dir / "receiver_private_dh.txt",
        output_message_path=recovered_path,
    )

    print(f"Signature Schnorr valid     : {decryption_result['signature_valid']}")
    print(f"Kunci DH = kunci RSA        : {decryption_result['dh_check']['aes_key_from_dh_equals_rsa_key']}")
    print(f"Hash plaintext cocok        : {decryption_result['plaintext_matches_hash']}")
    print(f"Output pesan hasil dekripsi : {recovered_path}")
    print("\nKESIMPULAN: Sistem berhasil. Pesan dapat diekstrak, signature valid, dan plaintext pulih utuh.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Program Kripto Hibrida + Steganografi LSB")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("demo", help="Menjalankan demo lengkap otomatis")

    cover_parser = subparsers.add_parser("make-cover", help="Membuat cover image PNG")
    cover_parser.add_argument("--output", default=str(project_root() / "assets" / "cover.png"))

    encrypt_parser = subparsers.add_parser("encrypt", help="Enkripsi dan sisipkan pesan ke gambar")
    encrypt_parser.add_argument("--message", required=True, help="Path file pesan plaintext")
    encrypt_parser.add_argument("--cover", required=True, help="Path gambar cover PNG/JPG")
    encrypt_parser.add_argument("--stego", default=str(project_root() / "output" / "stego_image.png"))
    encrypt_parser.add_argument("--outdir", default=str(project_root() / "output"))
    encrypt_parser.add_argument("--name", default=DEFAULT_NAME)
    encrypt_parser.add_argument("--nim", default=DEFAULT_NIM)

    decrypt_parser = subparsers.add_parser("decrypt", help="Ekstrak dan dekripsi pesan dari gambar stego")
    decrypt_parser.add_argument("--stego", required=True, help="Path gambar stego PNG")
    decrypt_parser.add_argument("--rsa-private", required=True, help="Path private key RSA penerima")
    decrypt_parser.add_argument("--dh-private", help="Path private key DH penerima untuk pengecekan")
    decrypt_parser.add_argument("--output", default=str(project_root() / "output" / "recovered_message.txt"))

    args = parser.parse_args()

    if args.command == "demo" or args.command is None:
        run_demo()
    elif args.command == "make-cover":
        generate_cover(args.output)
        print(f"Cover image dibuat: {args.output}")
    elif args.command == "encrypt":
        result = encrypt_and_hide(args.message, args.cover, args.stego, args.outdir, args.name, args.nim)
        print("Enkripsi dan steganografi selesai.")
        print(f"Stego image: {result['stego_image']}")
        print(f"Private RSA penerima: {result['receiver_private_rsa']}")
        print(f"Private DH penerima: {result['receiver_private_dh']}")
    elif args.command == "decrypt":
        result = extract_and_decrypt(args.stego, args.rsa_private, args.output, args.dh_private)
        print("Ekstraksi, verifikasi, dan dekripsi selesai.")
        print(f"Signature valid: {result['signature_valid']}")
        print(f"Hash plaintext cocok: {result['plaintext_matches_hash']}")
        print(f"Output pesan: {result['output_message']}")


if __name__ == "__main__":
    main()
