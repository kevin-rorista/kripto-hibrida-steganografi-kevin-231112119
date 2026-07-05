# Program Kripto Hibrida + Steganografi

**Nama:** Kevin Rorista Kaban  
**NIM:** 231112119

Project ini mengimplementasikan sistem pengamanan data yang melibatkan:

1. AES-256-GCM untuk enkripsi pesan.
2. RSA-2048-OAEP-SHA256 untuk pengamanan kunci AES.
3. Schnorr untuk tanda tangan digital.
4. SHA-256 untuk hashing dan penurunan kunci.
5. Diffie-Hellman untuk pertukaran kunci sesi.
6. Steganografi modifikasi LSB dengan header panjang payload 32-bit.

> Catatan: Parameter Diffie-Hellman dan Schnorr dibuat kecil agar proses matematika mudah dibaca di laporan. Untuk implementasi produksi harus memakai parameter besar dan standar.

## Struktur Folder

```text
hybrid_stego_crypto_kevin/
├── assets/
│   └── cover.png
├── input/
│   └── pesan.txt
├── output/
│   ├── stego_image.png
│   ├── recovered_message.txt
│   ├── receiver_private_rsa.pem
│   ├── receiver_private_dh.txt
│   └── secure_package_public.json
├── src/
│   ├── crypto_utils.py
│   ├── generate_cover.py
│   ├── hybrid_system.py
│   ├── main.py
│   └── stego_lsb.py
├── requirements.txt
└── README.md
```

## Cara Menjalankan

### 1. Buat virtual environment

```bash
python -m venv venv
```

Windows:

```bash
venv\Scripts\activate
```

Linux/Mac:

```bash
source venv/bin/activate
```

### 2. Install dependency

```bash
pip install -r requirements.txt
```

### 3. Jalankan demo lengkap

```bash
python src/main.py demo
```

Perintah ini akan:

1. Membuat gambar cover jika belum ada.
2. Membaca pesan dari `input/pesan.txt`.
3. Membuat kunci Diffie-Hellman.
4. Mengenkripsi pesan dengan AES-256-GCM.
5. Mengamankan kunci AES dengan RSA-OAEP.
6. Membuat hash SHA-256.
7. Membuat tanda tangan Schnorr.
8. Menyisipkan paket ke gambar dengan modifikasi LSB.
9. Mengekstrak paket dari gambar stego.
10. Memverifikasi tanda tangan Schnorr.
11. Mendekripsi pesan dan memeriksa hash.

### 4. Menjalankan perintah manual

Membuat cover:

```bash
python src/main.py make-cover --output assets/cover.png
```

Enkripsi + steganografi:

```bash
python src/main.py encrypt --message input/pesan.txt --cover assets/cover.png --stego output/stego_image.png --outdir output
```

Ekstraksi + verifikasi + dekripsi:

```bash
python src/main.py decrypt --stego output/stego_image.png --rsa-private output/receiver_private_rsa.pem --dh-private output/receiver_private_dh.txt --output output/recovered_message.txt
```

## Output yang Diharapkan

Program akan menampilkan bahwa:

- Signature Schnorr valid bernilai `True`.
- Kunci dari DH sama dengan kunci hasil dekripsi RSA bernilai `True`.
- Hash plaintext cocok bernilai `True`.
- Pesan berhasil dipulihkan di `output/recovered_message.txt`.
