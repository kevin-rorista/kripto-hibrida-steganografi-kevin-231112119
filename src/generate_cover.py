"""Membuat gambar cover PNG untuk demo steganografi."""

from pathlib import Path
from PIL import Image, ImageDraw, ImageFont


def generate_cover(output_path: str | Path, width: int = 900, height: int = 600) -> None:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    image = Image.new("RGB", (width, height), (235, 240, 248))
    draw = ImageDraw.Draw(image)

    for y in range(height):
        r = 220 + (y * 20 // height)
        g = 230 + (y * 15 // height)
        b = 245
        draw.line((0, y, width, y), fill=(r, g, b))

    # Elemen visual sederhana agar gambar tidak polos.
    for i in range(12):
        x0 = 50 + i * 70
        y0 = 80 + (i % 4) * 80
        draw.ellipse((x0, y0, x0 + 90, y0 + 90), outline=(80, 110, 160), width=3)

    title = "Cover Image - Hybrid Crypto + LSB"
    subtitle = "Kevin Rorista Kaban | 231112119"
    draw.rectangle((40, height - 125, width - 40, height - 45), fill=(255, 255, 255), outline=(45, 76, 130), width=3)
    draw.text((70, height - 105), title, fill=(20, 45, 90))
    draw.text((70, height - 78), subtitle, fill=(20, 45, 90))

    image.save(output_path, format="PNG")


if __name__ == "__main__":
    generate_cover(Path(__file__).resolve().parents[1] / "assets" / "cover.png")
    print("Cover image generated.")
