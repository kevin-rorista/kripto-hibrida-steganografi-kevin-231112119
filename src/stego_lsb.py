"""
stego_lsb.py
Implementasi steganografi modifikasi LSB pada citra RGB.

Modifikasi yang digunakan:
- Data tidak langsung ditanam begitu saja, tetapi diawali header 32-bit berisi panjang payload.
- Payload disimpan sebagai bit di Least Significant Bit kanal RGB secara berurutan.
- Saat ekstraksi, program membaca 32 bit pertama sebagai panjang, lalu membaca payload sesuai panjang tersebut.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, List

from PIL import Image


HEADER_BITS = 32


def _bytes_to_bits(data: bytes) -> List[int]:
    bits: List[int] = []
    for byte in data:
        for bit_index in range(7, -1, -1):
            bits.append((byte >> bit_index) & 1)
    return bits


def _bits_to_bytes(bits: Iterable[int]) -> bytes:
    bit_list = list(bits)
    output = bytearray()
    for i in range(0, len(bit_list), 8):
        chunk = bit_list[i : i + 8]
        if len(chunk) < 8:
            break
        value = 0
        for bit in chunk:
            value = (value << 1) | bit
        output.append(value)
    return bytes(output)


def _int_to_32_bits(value: int) -> List[int]:
    if value < 0 or value >= 2**32:
        raise ValueError("Panjang payload harus berada pada rentang 0 sampai 2^32-1.")
    return [(value >> bit_index) & 1 for bit_index in range(31, -1, -1)]


def _bits_to_int(bits: Iterable[int]) -> int:
    value = 0
    for bit in bits:
        value = (value << 1) | int(bit)
    return value


def hide_payload_lsb(cover_image_path: str | Path, output_image_path: str | Path, payload: bytes) -> None:
    """Menyisipkan payload ke gambar cover menggunakan LSB RGB."""
    cover_image_path = Path(cover_image_path)
    output_image_path = Path(output_image_path)

    image = Image.open(cover_image_path).convert("RGB")
    pixels = bytearray(image.tobytes())

    payload_bits = _int_to_32_bits(len(payload)) + _bytes_to_bits(payload)
    if len(payload_bits) > len(pixels):
        capacity_bytes = (len(pixels) - HEADER_BITS) // 8
        raise ValueError(
            f"Payload terlalu besar. Kapasitas gambar sekitar {capacity_bytes} bytes, "
            f"sedangkan payload {len(payload)} bytes."
        )

    for index, bit in enumerate(payload_bits):
        pixels[index] = (pixels[index] & 0xFE) | bit

    output = Image.frombytes("RGB", image.size, bytes(pixels))
    output_image_path.parent.mkdir(parents=True, exist_ok=True)
    output.save(output_image_path, format="PNG")


def extract_payload_lsb(stego_image_path: str | Path) -> bytes:
    """Mengambil payload yang disisipkan dari gambar stego."""
    stego_image_path = Path(stego_image_path)
    image = Image.open(stego_image_path).convert("RGB")
    pixels = bytearray(image.tobytes())

    length_bits = [pixels[i] & 1 for i in range(HEADER_BITS)]
    payload_length = _bits_to_int(length_bits)
    total_bits = payload_length * 8

    if HEADER_BITS + total_bits > len(pixels):
        raise ValueError("Header payload tidak valid atau gambar stego rusak.")

    payload_bits = [pixels[HEADER_BITS + i] & 1 for i in range(total_bits)]
    return _bits_to_bytes(payload_bits)
