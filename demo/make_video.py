"""Cuts the raw screen recording into the 2-minute silent demo with English captions.

    .venv/Scripts/python.exe demo/make_video.py        # writes demo/VulnScout_demo.mp4

Needs imageio-ffmpeg (bundled ffmpeg) and Pillow. The raw recording is demo/raw/HW5_Video.mp4.
"""
import subprocess
import tempfile
from pathlib import Path

import imageio_ffmpeg
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
RAW = HERE / "raw" / "HW5_Video.mp4"
OUT = HERE / "VulnScout_demo.mp4"
FF = imageio_ffmpeg.get_ffmpeg_exe()
W, H, FPS = 1920, 1080, 30
FONT = "C:/Windows/Fonts/segoeui.ttf"
BOLD = "C:/Windows/Fonts/segoeuib.ttf"
INK, BAR, ACCENT = (255, 255, 255), (17, 24, 39, 235), (99, 102, 241)

# (start s, end s, speed, caption, sub-caption) on the raw recording
SEGMENTS = [
    (28, 42, 4, "VulnScout: ask which known vulnerabilities affect a dependency version, and what to fix first.",
     "Every fact comes from NVD, CVE.org, OSV, CISA KEV and FIRST EPSS, not from the model's memory."),
    (42, 49, 1, "Question 1: \"Is lodash 4.17.15 affected by anything that is actively exploited?\"", ""),
    (49, 69, 4, "The agent works step by step: product lookup  \u2192  package registry check  \u2192  vulnerability lookup",
     "Each tool call appears as a step above the answer (sped up 4\u00d7)."),
    (69, 79, 1, "Answer: 5 CVEs affect 4.17.15, and none is in CISA's Known Exploited Vulnerabilities catalog.",
     "They are ranked by exploitation likelihood (EPSS); upgrading to 4.18.1 fixes all five."),
    (79, 94, 1.5, "Every CVE links to its source record, here CVE-2021-23337 on NVD.", ""),
    (94, 112, 1.5, "Each step expands to show the raw tool output behind the answer.",
     "Here the product-dictionary matches, then the per-CVE evidence from the vulnerability lookup."),
    (132, 140, 1, "Question 2, same conversation: \"Our Java service runs Log4j 2.14.1. What should we fix first?\"", ""),
    (140, 166, 6, "Same tool chain, now for Log4j (sped up 6\u00d7).", ""),
    (169, 179, 1, "Known-exploited first: Log4Shell (CVE-2021-44228) and CVE-2021-45046 are in CISA KEV.",
     "10 CVEs affect 2.14.1, ranked KEV \u2192 EPSS \u2192 CVSS, each linked to its record."),
    (179, 195.5, 1, "One upgrade, to 2.25.5, fixes all 10 CVEs.",
     "It also warns against 2.26.0, which a newer CVE record says is still affected."),
]

TITLE = ("VulnScout", "A tool-grounded chatbot for dependency vulnerability triage",
         "Yuanhao Cao  \u00b7  INFO7375 Final Project  \u00b7  Fall 2026")
RESULTS = [
    ("Evaluation on 119 held-out questions about 8 products unseen in training", None),
    ("Claude Opus 5.5 + VulnScout tools", "99.8% recall  \u00b7  100% precision  \u00b7  0 unsupported CVE IDs"),
    ("Same model, no tools", "61.9% recall  \u00b7  380 CVE IDs that do not affect the asked version"),
    ("Qwen3-4B fine-tuned with LoRA on the tools", "93.4% recall (44.1% before fine-tuning)"),
]


def font(size, bold=False):
    return ImageFont.truetype(BOLD if bold else FONT, size)


def caption_png(text, sub, path):
    """A translucent bar across the top of the frame, over the browser chrome and page header."""
    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    h = 128 if sub else 92
    d.rectangle([0, 0, W, h], fill=BAR)
    d.rectangle([0, h - 6, W, h], fill=ACCENT)
    d.text((48, 18), text, font=font(40, True), fill=INK)
    if sub:
        d.text((48, 72), sub, font=font(31), fill=(209, 213, 219))
    img.save(path)


def card_png(path, kind):
    img = Image.new("RGB", (W, H), (17, 24, 39))
    d = ImageDraw.Draw(img)
    if kind == "title":
        name, tagline, by = TITLE
        d.text((W // 2, 400), name, font=font(120, True), fill=INK, anchor="mm")
        d.rectangle([W // 2 - 90, 480, W // 2 + 90, 486], fill=ACCENT)
        d.text((W // 2, 560), tagline, font=font(48), fill=INK, anchor="mm")
        d.text((W // 2, 660), by, font=font(34), fill=(156, 163, 175), anchor="mm")
    else:
        head, _ = RESULTS[0]
        d.text((W // 2, 230), head, font=font(46, True), fill=INK, anchor="mm")
        d.rectangle([W // 2 - 90, 285, W // 2 + 90, 291], fill=ACCENT)
        y = 380
        for label, value in RESULTS[1:]:
            d.text((260, y), label, font=font(40, True), fill=INK)
            d.text((260, y + 58), value, font=font(38), fill=(199, 210, 254))
            y += 170
        d.text((W // 2, 960), "Code: github.com/caoyuanhao/VulnScout", font=font(34), fill=(156, 163, 175),
               anchor="mm")
    img.save(path)


def run(args):
    subprocess.run([FF, "-hide_banner", "-loglevel", "error", "-y", *args], check=True)


ENC = ["-c:v", "libx264", "-preset", "medium", "-crf", "20", "-pix_fmt", "yuv420p", "-r", str(FPS), "-an"]


def main():
    tmp = Path(tempfile.mkdtemp(prefix="vulnscout_demo_"))
    parts = []

    for kind, secs in (("title", 3.5),):
        card_png(tmp / f"{kind}.png", kind)
        run(["-loop", "1", "-t", str(secs), "-i", str(tmp / f"{kind}.png"), *ENC, str(tmp / f"{kind}.mp4")])
        parts.append(tmp / f"{kind}.mp4")

    for i, (a, b, speed, text, sub) in enumerate(SEGMENTS):
        cap = tmp / f"cap{i}.png"
        caption_png(text, sub, cap)
        seg = tmp / f"seg{i}.mp4"
        run(["-ss", str(a), "-to", str(b), "-i", str(RAW), "-i", str(cap), "-filter_complex",
             f"[0:v]scale={W}:{H},setpts=PTS/{speed}[v];[v][1:v]overlay=0:0", *ENC, str(seg)])
        parts.append(seg)

    card_png(tmp / "results.png", "results")
    run(["-loop", "1", "-t", "8", "-i", str(tmp / "results.png"), *ENC, str(tmp / "results.mp4")])
    parts.append(tmp / "results.mp4")

    (tmp / "list.txt").write_text("".join(f"file '{p.as_posix()}'\n" for p in parts), encoding="utf-8")
    run(["-f", "concat", "-safe", "0", "-i", str(tmp / "list.txt"), "-c", "copy", "-movflags", "+faststart",
         str(OUT)])
    print(OUT)


if __name__ == "__main__":
    main()
