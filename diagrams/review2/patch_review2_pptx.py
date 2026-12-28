"""Replace the hard-to-read pictures in the Review 2 deck with the slide-sized versions in slides/.

    .venv/Scripts/python.exe diagrams/review2/patch_review2_pptx.py SRC.pptx OUT.pptx

Diagrams get an SVG (vector) layer with a 300 dpi PNG fallback; screenshots are 2x PNG crops. Each picture
keeps its slide, but its frame is enlarged to the free area of the slide. Nothing else in the deck changes.
"""
import re
import sys
import zipfile
from pathlib import Path

from PIL import Image

S = Path(__file__).resolve().parent / "slides"
EMU = 914400
SVG_EXT = ('<a:extLst><a:ext uri="{96DAC541-7B7A-43D3-8B79-37D633B846F1}">'
           '<asvg:svgBlip xmlns:asvg="http://schemas.microsoft.com/office/drawing/2016/SVG/main" '
           'r:embed="{rid}"/></a:ext></a:extLst>')

# slide, picture shape name, image stem, frame (x, y, w, h) in inches; h=None keeps the image's aspect ratio
JOBS = [
    (10, "Google Shape;150;p10", "s10-architecture", (0.25, 1.05, 9.5, None)),
    (11, "Google Shape;158;p11", "s11-use-case", (0.25, 1.78, 9.5, None)),
    (13, "Google Shape;171;p13", "s13-class", (0.25, 1.78, 9.5, None)),
    (14, "Google Shape;177;p14", "s14-sequence", (0.25, 1.05, 9.5, None)),
    (15, "Google Shape;184;p15", "s15-dfd", (0.25, 1.05, 9.5, None)),
    (24, "Google Shape;242;p24", "s24-overview", ("center", 2.35, None, 4.25)),
    (25, "Google Shape;250;p25", "s25-upload-result", ("center", 2.68, None, 3.92)),
    (26, "Google Shape;258;p26", "s26-alert-detail", (0.33, 2.41, None, 4.16)),
    (26, "Google Shape;260;p26", "s26-history", (6.85, 3.98, 3.0, None)),
    (30, "Google Shape;294;p30", "s30-results", (0.82, 2.95, 8.37, None)),
    (34, "Google Shape;319;p34", "s34-questions", (2.77, 2.51, 4.1, None)),
    (35, "Google Shape;324;p35", "s35-thank-you", (0.0, 0.0, 10.0, None)),
]


def frame(stem, spec):
    w_px, h_px = Image.open(S / f"{stem}.png").size
    ar = w_px / h_px
    x, y, w, h = spec
    if w is None:
        w = h * ar
    if h is None:
        h = w / ar
    if x == "center":
        x = (10 - w) / 2
    return [int(round(v * EMU)) for v in (x, y, w, h)]


def main(src, out, with_svg=False):
    zin = zipfile.ZipFile(src)
    files = {n: zin.read(n) for n in zin.namelist()}
    infos = {i.filename: i for i in zin.infolist()}
    old_targets = set()
    for n, name, stem, spec in JOBS:
        sx, rx = f"ppt/slides/slide{n}.xml", f"ppt/slides/_rels/slide{n}.xml.rels"
        xml, rels = files[sx].decode("utf8"), files[rx].decode("utf8")
        m = re.search(r'<p:pic><p:nvPicPr><p:cNvPr id="\d+" name="' + re.escape(name) + r'".*?</p:pic>', xml, re.S)
        assert m, (n, name)
        pic = m.group(0)
        rid = re.search(r'<a:blip r:embed="(rId\d+)"', pic).group(1)
        old = re.search(r'Id="' + rid + r'"[^>]*Target="\.\./media/([^"]+)"', rels).group(1)
        old_targets.add(old)
        # every picture gets its own new relationships: two pictures may share one (slide 26 crops one image twice)
        def add_rel(target):
            nonlocal rels
            nums = [int(k) for k in re.findall(r'Id="rId(\d+)"', rels)]
            r_new = f"rId{max(nums) + 1}"
            rels = rels.replace("</Relationships>",
                                f'<Relationship Id="{r_new}" Type="http://schemas.openxmlformats.org/officeDocument/'
                                f'2006/relationships/image" Target="../media/{target}"/></Relationships>')
            return r_new
        png = f"r2fix_{stem}.png"
        files[f"ppt/media/{png}"] = (S / f"{stem}.png").read_bytes()
        prid = add_rel(png)
        blip_inner = ""
        if with_svg and (S / f"{stem}.svg").exists():   # off by default: Google Slides/Docs fail on SVG layers
            svg = f"r2fix_{stem}.svg"
            files[f"ppt/media/{svg}"] = (S / f"{stem}.svg").read_bytes()
            blip_inner = SVG_EXT.replace("{rid}", add_rel(svg))
        new = re.sub(r'<a:blip r:embed="' + rid + r'"(?:/>|>.*?</a:blip>)',
                     f'<a:blip r:embed="{prid}">{blip_inner}</a:blip>', pic, flags=re.S)
        new = re.sub(r'<a:srcRect[^>]*/>', '<a:srcRect/>', new)
        x, y, w, h = frame(stem, spec)
        new = re.sub(r'<a:off x="-?\d+" y="-?\d+"/><a:ext cx="\d+" cy="\d+"/>',
                     f'<a:off x="{x}" y="{y}"/><a:ext cx="{w}" cy="{h}"/>', new, count=1)
        xml = xml.replace(pic, new)
        files[sx], files[rx] = xml.encode("utf8"), rels.encode("utf8")
        print(f"slide {n:2d}  {stem:20s} {old:12s} -> frame {w/EMU:.2f} x {h/EMU:.2f} in at ({x/EMU:.2f}, {y/EMU:.2f})")
    # drop image relationships the patched slides no longer use, then media nothing references any more
    for n in {j[0] for j in JOBS}:
        sx, rx = f"ppt/slides/slide{n}.xml", f"ppt/slides/_rels/slide{n}.xml.rels"
        xml, rels = files[sx].decode("utf8"), files[rx].decode("utf8")
        for r_m in re.finditer(r'<Relationship Id="(rId\d+)" Type="[^"]*/image" Target="[^"]*"/>', rels):
            if f'r:embed="{r_m.group(1)}"' not in xml:
                rels = rels.replace(r_m.group(0), "")
        files[rx] = rels.encode("utf8")
    all_rels = "".join(v.decode("utf8", "ignore") for k, v in files.items() if k.endswith(".rels"))
    for t in old_targets:
        if f"media/{t}" not in all_rels:
            files.pop(f"ppt/media/{t}", None)
            print("removed unused", t)
    ct = files["[Content_Types].xml"].decode("utf8")
    if 'Extension="svg"' not in ct:
        ct = re.sub(r"(<Types[^>]*>)", r'\1<Default Extension="svg" ContentType="image/svg+xml"/>', ct, count=1)
    files["[Content_Types].xml"] = ct.encode("utf8")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zo:
        for name, data in files.items():
            info = infos.get(name)
            if info is not None:
                zo.writestr(info, data)
            else:
                zo.writestr(name, data)
    print("written", out)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], with_svg="--svg" in sys.argv[3:])
