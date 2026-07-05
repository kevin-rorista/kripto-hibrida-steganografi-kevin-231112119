# Panduan Upload ke GitHub

## Cara cepat melalui website GitHub

1. Login ke GitHub.
2. Klik **New repository**.
3. Isi nama repository, misalnya `hybrid-stego-crypto-kevin`.
4. Pilih **Public** atau **Private** sesuai kebutuhan.
5. Klik **Create repository**.
6. Ekstrak file ZIP project ini.
7. Upload seluruh isi folder `hybrid_stego_crypto_kevin` ke repository.
8. Pastikan file penting berikut ikut terupload:
   - `src/main.py`
   - `src/crypto_utils.py`
   - `src/hybrid_system.py`
   - `src/stego_lsb.py`
   - `src/generate_cover.py`
   - `requirements.txt`
   - `README.md`
   - `input/pesan.txt`
   - `assets/cover.png`
   - `output/demo_log.txt`
   - `output/stego_image.png`
   - `output/recovered_message.txt`
   - `docs/Laporan_Program_Kripto_Hibrida_Kevin_Rorista_Kaban.docx`

## Cara melalui Git CLI

```bash
git init
git add .
git commit -m "Initial commit - program kripto hibrida dan steganografi"
git branch -M main
git remote add origin https://github.com/USERNAME/hybrid-stego-crypto-kevin.git
git push -u origin main
```

Ganti `USERNAME` dengan username GitHub kamu.
