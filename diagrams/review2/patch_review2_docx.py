"""Replace the unclear figures in the Review 2 report (.docx) with the clear versions.

    .venv/Scripts/python.exe diagrams/review2/patch_review2_docx.py SRC.docx OUT.docx SHOTS_DIR

Figures are 300 dpi PNGs (add --svg for vector layers: Word only, Google Docs cannot open them); screenshots are 3x PNG captures of the same
database state the report describes (25 Nov 2026 backup). Captions and text are not touched.
"""
import re
import sys
import zipfile
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
EMU = 914400
SVG_EXT = ('<a:extLst><a:ext uri="{96DAC541-7B7A-43D3-8B79-37D633B846F1}">'
           '<asvg:svgBlip xmlns:asvg="http://schemas.microsoft.com/office/drawing/2016/SVG/main" '
           'r:embed="{rid}"/></a:ext></a:extLst>')
MAX_W, MAX_H = 6.45, 8.2   # inches: text width of the page; height leaves room for the caption


def jobs(shots):
    s, r, f = HERE / "slides", HERE / "report", Path(shots)
    return {  # old media file: (new image, display width in inches or None for the page width)
        "image12.png": (r / "fig4.1-er.png", None),
        "image18.png": (r / "fig4.2.1-dfd0.png", None),
        "image16.png": (s / "s15-dfd.png", None),
        "image21.png": (s / "s11-use-case.png", None),
        "image20.png": (s / "s13-class.png", None),
        "image25.png": (s / "s14-sequence.png", None),
        "image22.png": (s / "s10-architecture.png", None),
        "image19.png": (f / "6.1-upload-form.png", None),
        "image23.png": (f / "6.2-ingestion.png", None),
        "image26.png": (f / "6.3-devices.png", None),
        "image5.jpg": (r / "ch7-blackbox.png", "keep"),
        "image29.png": (f / "10.1-login.png", 3.6),
        "image27.png": (f / "10.2-overview.png", None),
        "image4.png": (f / "10.3-upload-result.png", None),
        "image2.png": (f / "10.4-alerts.png", None),
        "image9.png": (f / "10.5-alert-detail.png", None),
        "image1.png": (f / "10.6-alert-status.png", 3.6),
        "image6.png": (f / "10.7-detection.png", None),
        "image7.png": (f / "10.8-audit.png", None),
        "image3.png": (f / "10.9-reports.png", None),
        "image11.png": (s / "s30-results.png", None),
        "image10.png": (r / "fig10.11-permutation.png", None),
    }


def main(src, out, shots, with_svg=False):
    J = jobs(shots)
    zin = zipfile.ZipFile(src)
    files = {n: zin.read(n) for n in zin.namelist()}
    infos = {i.filename: i for i in zin.infolist()}
    doc = files["word/document.xml"].decode("utf8")
    rels = files["word/_rels/document.xml.rels"].decode("utf8")
    rid2media = {m.group(1): m.group(2) for m in re.finditer(r'Id="(rId\d+)"[^>]*Target="media/([^"]+)"', rels)}
    rid2media.update({m.group(2): m.group(1) for m in re.finditer(r'Target="media/([^"]+)"[^>]*Id="(rId\d+)"', rels)})

    def add_rel(target):
        nonlocal rels
        nums = [int(k) for k in re.findall(r'Id="rId(\d+)"', rels)]
        rid = f"rId{max(nums) + 1}"
        rels = rels.replace("</Relationships>",
                            f'<Relationship Id="{rid}" Type="http://schemas.openxmlformats.org/officeDocument/'
                            f'2006/relationships/image" Target="media/{target}"/></Relationships>')
        return rid

    done = set()

    def repl(m):
        d = m.group(0)
        rid = re.search(r'<a:blip r:embed="(rId\d+)"', d)
        old = rid2media.get(rid.group(1)) if rid else None
        if old not in J:
            return d
        new_png, width = J[old]
        stem = new_png.stem
        files[f"word/media/r2fix_{stem}.png"] = new_png.read_bytes()
        prid = add_rel(f"r2fix_{stem}.png")
        inner = ""
        svg = new_png.with_suffix(".svg")
        if with_svg and svg.exists():   # off by default: Google Docs fails to open a .docx with SVG layers
            files[f"word/media/r2fix_{stem}.svg"] = svg.read_bytes()
            inner = SVG_EXT.replace("{rid}", add_rel(f"r2fix_{stem}.svg"))
        d = re.sub(r'<a:blip r:embed="rId\d+"(?:/>|>.*?</a:blip>)', f'<a:blip r:embed="{prid}">{inner}</a:blip>',
                   d, flags=re.S)
        d = re.sub(r"<a:srcRect[^>]*/>", "<a:srcRect/>", d)
        w_px, h_px = Image.open(new_png).size
        ar = w_px / h_px
        if width == "keep":
            cx = int(re.search(r'<wp:extent cx="(\d+)"', d).group(1)); w_in = cx / EMU
        else:
            w_in = width or MAX_W
        h_in = w_in / ar
        if h_in > MAX_H:
            h_in, w_in = MAX_H, MAX_H * ar
        cx, cy = int(w_in * EMU), int(h_in * EMU)
        d = re.sub(r'<wp:extent cx="\d+" cy="\d+"/>', f'<wp:extent cx="{cx}" cy="{cy}"/>', d)
        d = re.sub(r'(<pic:spPr[^>]*>.*?<a:ext )cx="\d+" cy="\d+"', rf'\1cx="{cx}" cy="{cy}"', d, flags=re.S)
        done.add(old)
        print(f"{old:12s} -> {new_png.name:28s} {w_in:4.2f} x {h_in:4.2f} in")
        return d

    doc = re.sub(r"<w:drawing>.*?</w:drawing>", repl, doc, flags=re.S)
    missing = set(J) - done
    assert not missing, missing
    # drop relationships nothing uses any more, then media nothing references
    for r_m in re.finditer(r'<Relationship Id="(rId\d+)" Type="[^"]*/image" Target="media/([^"]+)"/>', rels):
        if f'r:embed="{r_m.group(1)}"' not in doc and f'r:id="{r_m.group(1)}"' not in doc:
            rels = rels.replace(r_m.group(0), "")
    for old in done:
        if f"media/{old}" not in rels:
            files.pop(f"word/media/{old}", None)
    files["word/document.xml"] = doc.encode("utf8")
    files["word/_rels/document.xml.rels"] = rels.encode("utf8")
    ct = files["[Content_Types].xml"].decode("utf8")
    if 'Extension="svg"' not in ct:
        ct = re.sub(r"(<Types[^>]*>)", r'\1<Default Extension="svg" ContentType="image/svg+xml"/>', ct, count=1)
    files["[Content_Types].xml"] = ct.encode("utf8")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zo:
        for name, data in files.items():
            zo.writestr(infos[name] if name in infos else name, data)
    print("written", out, "| figures replaced:", len(done))


if __name__ == "__main__":
    main(*sys.argv[1:4], with_svg="--svg" in sys.argv[4:])
