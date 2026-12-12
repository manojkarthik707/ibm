"""
Automated 16:9 College Project Presentation Generator for SENTINEX.
Uses SENTINEX's native Obsidian/Zinc SIEM workbench design system from styles.css.
"""
import re
import subprocess
from pathlib import Path
from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.oxml import parse_xml
from pptx.util import Inches, Pt

REPO_ROOT = Path(__file__).resolve().parent
ASSETS_DIR = REPO_ROOT / "assets"
OUT_PPTX = REPO_ROOT / "Project_Presentation.pptx"

# Design Tokens matching styles.css (SENTINEX Obsidian / Zinc SOC Workbench)
BG_HEX = "09090B"        # --bg
ELEVATED_HEX = "0F1014"  # --bg-elevated (topbar/chrome)
SURFACE_HEX = "121318"   # --surface (cards)
SURFACE2_HEX = "18181B"  # --surface-2 (pills, chips, table header)
BORDER_HEX = "27272A"    # --border
TEXT_HEX = "FAFAFA"      # --text
TEXT2_HEX = "D4D4D8"     # --text-2
MUTED_HEX = "A1A1AA"     # --muted-2
BRAND_X_HEX = "38BDF8"   # .brand-x sky cyan-blue
ACCENT_HEX = "818CF8"    # --accent indigo
SUCCESS_HEX = "10B981"   # --success emerald
WARN_HEX = "F59E0B"      # --warn amber
DANGER_HEX = "F43F5E"    # --danger rose

C_BG = RGBColor.from_string(BG_HEX)
C_ELEVATED = RGBColor.from_string(ELEVATED_HEX)
C_SURFACE = RGBColor.from_string(SURFACE_HEX)
C_SURFACE2 = RGBColor.from_string(SURFACE2_HEX)
C_BORDER = RGBColor.from_string(BORDER_HEX)
C_TEXT = RGBColor.from_string(TEXT_HEX)
C_TEXT2 = RGBColor.from_string(TEXT2_HEX)
C_MUTED = RGBColor.from_string(MUTED_HEX)
C_SKY = RGBColor.from_string(BRAND_X_HEX)
C_INDIGO = RGBColor.from_string(ACCENT_HEX)
C_SUCCESS = RGBColor.from_string(SUCCESS_HEX)
C_WARN = RGBColor.from_string(WARN_HEX)
C_DANGER = RGBColor.from_string(DANGER_HEX)

SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.5)
MARGIN = Inches(0.5)
CONTENT_W = SLIDE_W - 2 * MARGIN  # 12.333 in
FONT_UI = "Segoe UI"
FONT_CODE = "Consolas"

STUDENT = {
    "name": "MANOJ KARTHIK B",
    "college": "SKCET (Sri Krishna College of Engineering & Technology)",
    "dept": "CYS - A (Cyber Security)",
}

MISSING_ASSETS = []


def get_github_url():
    """Auto-discover GitHub URL from git remote origin, normalized to HTTPS."""
    try:
        raw = subprocess.check_output(
            ["git", "remote", "get-url", "origin"],
            cwd=str(REPO_ROOT),
            text=True,
        ).strip()
    except Exception:
        return "https://github.com/manojkarthik707/ibm"
    if raw.startswith("git@"):
        raw = raw.replace(":", "/", 1).replace("git@", "https://", 1)
    if raw.endswith(".git"):
        raw = raw[:-4]
    return raw


def discover_project_meta():
    """Auto-discover project title and subtitle from README.md."""
    readme = REPO_ROOT / "README.md"
    title = "SENTINEX"
    subtitle = "AI-Powered SOC & Security Log Analyzer"
    if readme.exists():
        first_line = readme.read_text(encoding="utf-8").splitlines()[0].lstrip("# ").strip()
        if "—" in first_line:
            parts = [p.strip() for p in first_line.split("—", 1)]
            title, subtitle = parts[0], parts[1]
        elif first_line:
            title = first_line
    return title, subtitle


def extract_snippet(rel_path, start_line, end_line, comment_header):
    """Extract syntactically intact lines (max 25) from a repo file."""
    lines = (REPO_ROOT / rel_path).read_text(encoding="utf-8").splitlines()
    block = [l for l in lines[start_line - 1 : end_line] if l.strip() != ""]
    if len(block) > 24:
        block = block[:24]
    dedented = [line[2:] if line.startswith("  ") else line for line in block]
    return comment_header + "\n" + "\n".join(dedented)


def set_theme_hyperlink_color(prs, hex_color=BRAND_X_HEX):
    """Ensure PowerPoint renders clickable hyperlinks in SENTINEX sky-blue color."""
    master = prs.slide_masters[0]
    for rel in master.part.rels.values():
        if "theme" in rel.reltype:
            theme_part = rel.target_part
            theme_el = parse_xml(theme_part.blob)
            for tag in ("a:hlink", "a:folHlink"):
                el = theme_el.find(f".//{tag}", theme_el.nsmap)
                if el is not None:
                    for child in list(el):
                        el.remove(child)
                    el.append(parse_xml(f'<a:srgbClr xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" val="{hex_color}"/>'))
            from lxml import etree
            theme_part._blob = etree.tostring(theme_el, xml_declaration=True, encoding="UTF-8", standalone=True)
            break


def set_slide_bg(slide, color=C_BG):
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = color


def set_shape_border(shape, color=C_BORDER, width_pt=1.0):
    shape.line.color.rgb = color
    shape.line.width = Pt(width_pt)


def add_pill(slide, left, top, width, height, text, dot_color=None, text_color=C_TEXT2, border_color=C_BORDER, fill_color=C_SURFACE2, font_size=12):
    """Add a SENTINEX-style topbar / metric badge pill."""
    pill = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
    pill.adjustments[0] = 0.25
    pill.fill.solid()
    pill.fill.fore_color.rgb = fill_color
    set_shape_border(pill, border_color, width_pt=1.0)
    tf = pill.text_frame
    tf.word_wrap = False
    tf.margin_left = tf.margin_right = Inches(0.08)
    tf.margin_top = tf.margin_bottom = 0
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    if dot_color is not None:
        rd = p.add_run()
        rd.text = "●  "
        rd.font.name = FONT_UI
        rd.font.size = Pt(font_size - 2)
        rd.font.color.rgb = dot_color
    rt = p.add_run()
    rt.text = text
    rt.font.name = FONT_CODE
    rt.font.size = Pt(font_size)
    rt.font.bold = True
    rt.font.color.rgb = text_color
    return pill


def add_header(slide, title_text, slide_num, module_tag="SOC MODULE", total_slides=9):
    """SENTINEX Workbench Topbar Header matching index.html .topbar + .brand-svg-mark."""
    bar_h = Inches(0.88)
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), SLIDE_W, bar_h)
    bar.fill.solid()
    bar.fill.fore_color.rgb = C_ELEVATED
    bar.line.fill.background()

    divider = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), bar_h, SLIDE_W, Pt(1))
    divider.fill.solid()
    divider.fill.fore_color.rgb = C_BORDER
    divider.line.fill.background()

    # SENTINEX shield-eye mark in top-left of header bar
    mark_path = ASSETS_DIR / "sentinex-mark.png"
    title_x = MARGIN
    if mark_path.exists():
        mark_h = Inches(0.42)
        with Image.open(mark_path) as im:
            mw, mh = im.size
        mark_w = int(mark_h * (mw / mh))
        pic = slide.shapes.add_picture(str(mark_path), MARGIN, Inches(0.23), mark_w, mark_h)
        pic._element._nvXxPr.cNvPr.set("descr", "SENTINEX logo mark")
        title_x = MARGIN + mark_w + Inches(0.14)

    tb = slide.shapes.add_textbox(title_x, Inches(0.12), Inches(8.92), Inches(0.64))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]
    r = p.add_run()
    r.text = title_text
    r.font.name = FONT_UI
    r.font.size = Pt(29)
    r.font.bold = True
    r.font.color.rgb = C_TEXT

    # SENTINEX meta pill + live slide counter on right
    add_pill(
        slide,
        SLIDE_W - MARGIN - Inches(2.78),
        Inches(0.26),
        Inches(1.80),
        Inches(0.36),
        module_tag,
        dot_color=C_SUCCESS,
        text_color=C_MUTED,
        border_color=C_BORDER,
        fill_color=C_SURFACE2,
        font_size=10,
    )

    add_pill(
        slide,
        SLIDE_W - MARGIN - Inches(0.86),
        Inches(0.26),
        Inches(0.86),
        Inches(0.36),
        f"{slide_num} / {total_slides}",
        dot_color=None,
        text_color=C_SKY,
        border_color=C_BORDER,
        fill_color=C_SURFACE2,
        font_size=12,
    )


def add_card(slide, left, top, width, height, border_color=C_BORDER, fill_color=C_SURFACE, radius=0.04):
    card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
    card.adjustments[0] = radius
    card.fill.solid()
    card.fill.fore_color.rgb = fill_color
    set_shape_border(card, border_color, width_pt=1.0)
    return card


def set_pic_rounded_and_alt(pic, alt_text, border_color=C_BORDER, width_pt=1.0, radius_val=2400):
    """Apply rounded-corner crop, thin zinc border, and alt text directly to a Picture shape."""
    cNvPr = pic._element._nvXxPr.cNvPr
    cNvPr.set("descr", alt_text)
    spPr = pic._element.spPr
    prstGeom = spPr.find(qn("a:prstGeom"))
    if prstGeom is not None:
        spPr.remove(prstGeom)
    new_geom = parse_xml(
        f'<a:prstGeom xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" prst="roundRect">'
        f'<a:avLst><a:gd name="adj" fmla="val {radius_val}"/></a:avLst>'
        f'</a:prstGeom>'
    )
    spPr.append(new_geom)
    pic.line.color.rgb = border_color
    pic.line.width = Pt(width_pt)


def add_image_box(slide, rel_path, left, top, max_w, max_h, alt_text, label_if_missing, border_color=C_BORDER):
    """Add image centered in (left, top, max_w, max_h) preserving aspect ratio, or a labelled missing frame."""
    full_path = REPO_ROOT / rel_path
    if not full_path.exists():
        MISSING_ASSETS.append(rel_path)
        frame = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, max_w, max_h)
        frame.adjustments[0] = 0.06
        frame.fill.solid()
        frame.fill.fore_color.rgb = C_SURFACE
        frame.line.color.rgb = C_MUTED
        frame.line.width = Pt(1.0)
        frame.line.dash_style = 4
        tf = frame.text_frame
        tf.word_wrap = True
        tf.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf.margin_left = tf.margin_right = Inches(0.08)
        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        r1 = p.add_run()
        r1.text = label_if_missing + "\n"
        r1.font.name = FONT_UI
        r1.font.size = Pt(14)
        r1.font.bold = True
        r1.font.color.rgb = C_TEXT
        r2 = p.add_run()
        r2.text = f"[{rel_path} missing]"
        r2.font.name = FONT_UI
        r2.font.size = Pt(10)
        r2.font.color.rgb = C_MUTED
        return frame

    with Image.open(full_path) as im:
        iw, ih = im.size
    ratio = iw / ih
    box_ratio = max_w / max_h
    if ratio >= box_ratio:
        w = max_w
        h = int(max_w / ratio)
    else:
        h = max_h
        w = int(max_h * ratio)
    x = left + int((max_w - w) / 2)
    y = top + int((max_h - h) / 2)
    pic = slide.shapes.add_picture(str(full_path), x, y, w, h)
    set_pic_rounded_and_alt(pic, alt_text, border_color=border_color, width_pt=1.0, radius_val=2400)
    return pic


def add_bullet_runs(tf, items, font_size=18, space_after=12, bullet_color=C_SKY, lead_color=C_TEXT):
    """Add crisp SENTINEX bullet lines (`▸ Lead: detail`) at >=18pt."""
    for idx, (lead, body) in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(space_after)
        p.line_spacing = 1.15

        rb = p.add_run()
        rb.text = "▸  "
        rb.font.name = FONT_UI
        rb.font.size = Pt(font_size)
        rb.font.bold = True
        rb.font.color.rgb = bullet_color

        rl = p.add_run()
        rl.text = lead + " "
        rl.font.name = FONT_UI
        rl.font.size = Pt(font_size)
        rl.font.bold = True
        rl.font.color.rgb = lead_color

        rt = p.add_run()
        rt.text = body
        rt.font.name = FONT_UI
        rt.font.size = Pt(font_size)
        rt.font.color.rgb = C_TEXT2


def render_grid_slides(prs, blank_layout, first_slide, specs, slide_title, module_tag, start_slide_num, max_per_slide=6):
    """Place images in an auto-fit grid with captions; add extra slides if > max_per_slide."""
    chunks = [specs[i : i + max_per_slide] for i in range(0, len(specs), max_per_slide)]
    for c_idx, chunk in enumerate(chunks):
        slide = first_slide if c_idx == 0 else prs.slides.add_slide(blank_layout)
        if c_idx > 0:
            set_slide_bg(slide)
            add_header(slide, slide_title, start_slide_num + c_idx, module_tag)

        n = len(chunk)
        if n <= 2:
            cols, rows = n, 1
        elif n <= 4:
            cols, rows = 2, 2
        else:
            cols, rows = 3, 2

        gap_x = Inches(0.45)
        gap_y = Inches(0.28)
        top_start = Inches(1.16)
        usable_h = SLIDE_H - top_start - Inches(0.32)
        cell_w = int((CONTENT_W - gap_x * (cols - 1)) / cols)
        cell_h = int((usable_h - gap_y * (rows - 1)) / rows)
        cap_h = Inches(0.42)
        img_h = cell_h - cap_h - Inches(0.06)

        for idx, (rel_path, caption, alt_text) in enumerate(chunk):
            r = idx // cols
            c = idx % cols
            x = MARGIN + c * (cell_w + gap_x)
            y = top_start + r * (cell_h + gap_y)
            add_image_box(slide, rel_path, x, y, cell_w, img_h, alt_text, caption)

            tb = slide.shapes.add_textbox(x, y + img_h + Inches(0.04), cell_w, cap_h)
            tf = tb.text_frame
            tf.word_wrap = True
            tf.vertical_anchor = MSO_ANCHOR.MIDDLE
            p = tf.paragraphs[0]
            p.alignment = PP_ALIGN.CENTER
            run = p.add_run()
            run.text = caption
            run.font.name = FONT_UI
            run.font.size = Pt(18)
            run.font.color.rgb = C_MUTED


def build_deck():
    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H
    set_theme_hyperlink_color(prs, BRAND_X_HEX)
    blank_layout = prs.slide_layouts[6]

    project_name, project_subtitle = discover_project_meta()
    github_url = get_github_url()

    # =========================================================================
    # SLIDE 1: TITLE SLIDE — SENTINEX Auth Portal & Branding Style
    # =========================================================================
    s1 = prs.slides.add_slide(blank_layout)
    set_slide_bg(s1)

    add_image_box(
        s1,
        "assets/ibm_logo.png",
        MARGIN,
        Inches(0.42),
        Inches(1.45),
        Inches(0.95),
        "IBM Logo",
        "IBM Logo",
    )
    add_image_box(
        s1,
        "assets/skcet_logo.png",
        Inches(4.35),
        Inches(0.42),
        Inches(4.633),
        Inches(0.95),
        "SKCET Sri Krishna College of Engineering and Technology Logo",
        "SKCET Logo",
    )
    add_image_box(
        s1,
        "assets/ict_logo.png",
        SLIDE_W - MARGIN - Inches(1.25),
        Inches(0.42),
        Inches(1.25),
        Inches(0.95),
        "ICT Academy Logo",
        "ICT Logo",
    )

    # Center SENTINEX Workbench Card (#121318 surface + #27272A zinc border)
    hero = add_card(
        s1,
        Inches(1.15),
        Inches(1.75),
        Inches(11.033),
        Inches(3.60),
        border_color=C_BORDER,
        fill_color=C_SURFACE,
        radius=0.04,
    )

    # Subtle top sky-blue accent bar inside hero card
    top_line = s1.shapes.add_shape(
        MSO_SHAPE.RECTANGLE,
        Inches(4.9),
        Inches(1.76),
        Inches(3.533),
        Pt(3),
    )
    top_line.fill.solid()
    top_line.fill.fore_color.rgb = C_SKY
    top_line.line.fill.background()

    eyebrow_tb = s1.shapes.add_textbox(Inches(1.5), Inches(1.98), Inches(10.333), Inches(0.40))
    etf = eyebrow_tb.text_frame
    ep = etf.paragraphs[0]
    ep.alignment = PP_ALIGN.CENTER
    er = ep.add_run()
    er.text = "CYBERSECURITY PROJECT PRESENTATION"
    er.font.name = FONT_CODE
    er.font.size = Pt(13)
    er.font.bold = True
    er.font.color.rgb = C_MUTED

    # Official SENTINEX Logo Lockup from project assets
    logo_path = ASSETS_DIR / "sentinex-logo.png"
    if logo_path.exists():
        with Image.open(logo_path) as im:
            lw, lh = im.size
        target_h = Inches(1.05)
        target_w = int(target_h * (lw / lh))
        lx = int((SLIDE_W - target_w) / 2)
        pic = s1.shapes.add_picture(str(logo_path), lx, Inches(2.48), target_w, target_h)
        pic._element._nvXxPr.cNvPr.set("descr", "SENTINEX Detect Analyze Respond Logo")
    else:
        tbox = s1.shapes.add_textbox(Inches(1.5), Inches(2.52), Inches(10.333), Inches(0.95))
        tp = tbox.text_frame.paragraphs[0]
        tp.alignment = PP_ALIGN.CENTER
        tr = tp.add_run()
        tr.text = project_name
        tr.font.name = FONT_UI
        tr.font.size = Pt(46)
        tr.font.bold = True
        tr.font.color.rgb = C_TEXT

    sub_tb = s1.shapes.add_textbox(Inches(1.5), Inches(3.74), Inches(10.333), Inches(0.48))
    stf = sub_tb.text_frame
    sp = stf.paragraphs[0]
    sp.alignment = PP_ALIGN.CENTER
    sr = sp.add_run()
    sr.text = project_subtitle
    sr.font.name = FONT_UI
    sr.font.size = Pt(20)
    sr.font.color.rgb = C_TEXT2

    # SENTINEX signature pills row
    pills = [
        ("CLIENT-SIDE ENGINE", C_SUCCESS, C_TEXT2),
        ("MITRE ATT&CK RULES", C_SKY, C_SKY),
        ("AI SOC COPILOT", C_INDIGO, C_INDIGO),
    ]
    pw, pg = Inches(2.45), Inches(0.18)
    start_px = int((SLIDE_W - (3 * pw + 2 * pg)) / 2)
    for i, (ptxt, dcol, tcol) in enumerate(pills):
        add_pill(
            s1,
            start_px + i * (pw + pg),
            Inches(4.50),
            pw,
            Inches(0.40),
            ptxt,
            dot_color=dcol if i == 0 else None,
            text_color=tcol,
            border_color=C_BORDER,
            fill_color=C_SURFACE2,
            font_size=11,
        )

    fb = s1.shapes.add_textbox(MARGIN, Inches(5.68), CONTENT_W, Inches(1.15))
    ftf = fb.text_frame
    ftf.word_wrap = True
    fp1 = ftf.paragraphs[0]
    fp1.alignment = PP_ALIGN.CENTER
    fp1.space_after = Pt(6)
    fr1 = fp1.add_run()
    fr1.text = STUDENT["name"]
    fr1.font.name = FONT_UI
    fr1.font.size = Pt(24)
    fr1.font.bold = True
    fr1.font.color.rgb = C_TEXT

    fp2 = ftf.add_paragraph()
    fp2.alignment = PP_ALIGN.CENTER
    fr2 = fp2.add_run()
    fr2.text = f"{STUDENT['college']}  •  {STUDENT['dept']}"
    fr2.font.name = FONT_UI
    fr2.font.size = Pt(18)
    fr2.font.color.rgb = C_MUTED

    # =========================================================================
    # SLIDE 2: LEARNING 1/3 — POST-QUANTUM CRYPTOGRAPHY
    # =========================================================================
    s2 = prs.slides.add_slide(blank_layout)
    set_slide_bg(s2)
    add_header(s2, "What I Learned: Post-Quantum Cryptography", 2, "LEARNING • 1 OF 3")

    card_w = Inches(5.95)
    card_h = Inches(4.02)
    left_card = add_card(s2, MARGIN, Inches(1.18), card_w, card_h)
    right_card = add_card(s2, MARGIN + card_w + Inches(0.433), Inches(1.18), card_w, card_h)

    for card, heading, h_color, b_color, bullets in [
        (
            left_card,
            "Why RSA & ECC Break (Shor)",
            C_DANGER,
            C_DANGER,
            [
                ("Asymmetric Weakness:", "RSA and ECC depend on integer factorization and discrete logs."),
                ("Quantum Speedup:", "Shor's algorithm solves both problems in polynomial time."),
                ("Result:", "Public-key encryption and signatures become unsafe at scale."),
            ],
        ),
        (
            right_card,
            "Symmetric Crypto (Grover)",
            C_SKY,
            C_SKY,
            [
                ("Quadratic Speedup:", "Grover's search cuts brute-force strength by half the bits."),
                ("Practical Fix:", "Doubling key size restores strong security margins."),
                ("Example:", "AES-256 and SHA-256 remain resilient against quantum search."),
            ],
        ),
    ]:
        tb = s2.shapes.add_textbox(
            card.left + Inches(0.30),
            card.top + Inches(0.24),
            card.width - Inches(0.60),
            Inches(0.48),
        )
        tf = tb.text_frame
        tf.word_wrap = True
        hp = tf.paragraphs[0]
        hr = hp.add_run()
        hr.text = heading
        hr.font.name = FONT_UI
        hr.font.size = Pt(20)
        hr.font.bold = True
        hr.font.color.rgb = h_color

        tb_b = s2.shapes.add_textbox(
            card.left + Inches(0.30),
            card.top + Inches(0.84),
            card.width - Inches(0.60),
            card.height - Inches(0.98),
        )
        btf = tb_b.text_frame
        btf.word_wrap = True
        add_bullet_runs(btf, bullets, font_size=18, space_after=12, bullet_color=b_color, lead_color=C_TEXT)

    badge_card = add_card(
        s2, MARGIN, Inches(5.46), CONTENT_W, Inches(1.44), border_color=C_INDIGO, fill_color=C_SURFACE
    )
    bb = s2.shapes.add_textbox(
        badge_card.left + Inches(0.32),
        badge_card.top + Inches(0.18),
        badge_card.width - Inches(0.64),
        badge_card.height - Inches(0.32),
    )
    btf = bb.text_frame
    btf.word_wrap = True
    bp0 = btf.paragraphs[0]
    bp0.space_after = Pt(6)
    br0 = bp0.add_run()
    br0.text = "My understanding level: 7/10"
    br0.font.name = FONT_UI
    br0.font.size = Pt(20)
    br0.font.bold = True
    br0.font.color.rgb = C_INDIGO

    bp1 = btf.add_paragraph()
    br1 = bp1.add_run()
    br1.text = "I understand why Shor threatens RSA/ECC and how NIST standards protect data, and I want deeper practice with lattice math."
    br1.font.name = FONT_UI
    br1.font.size = Pt(18)
    br1.font.color.rgb = C_TEXT2

    # =========================================================================
    # SLIDE 3: LEARNING 2/3 — KEY CONCEPTS & NIST PQC STANDARDS
    # =========================================================================
    s3 = prs.slides.add_slide(blank_layout)
    set_slide_bg(s3)
    add_header(s3, "Key Concepts & NIST PQC Standards", 3, "LEARNING • 2 OF 3")

    b3_box = s3.shapes.add_textbox(MARGIN, Inches(1.18), CONTENT_W, Inches(1.90))
    b3_tf = b3_box.text_frame
    b3_tf.word_wrap = True
    add_bullet_runs(
        b3_tf,
        [
            ("Lattice-Based:", "Hardness of module-lattice problems; fast and compact (ML-KEM, ML-DSA)."),
            ("Hash-Based:", "Relies only on hash collision resistance; conservative backup (SLH-DSA)."),
            ("Code-Based:", "Error-correcting codes for backup key encapsulation (e.g., NIST-selected HQC)."),
        ],
        font_size=18,
        space_after=10,
        bullet_color=C_SKY,
        lead_color=C_SKY,
    )

    rows, cols = 4, 4
    tbl_shape = s3.shapes.add_table(rows, cols, MARGIN, Inches(3.22), CONTENT_W, Inches(3.58))
    tbl = tbl_shape.table
    col_widths = [Inches(4.05), Inches(2.05), Inches(2.90), Inches(3.333)]
    for i, cw in enumerate(col_widths):
        tbl.columns[i].width = cw

    table_data = [
        ["NIST Standard", "Type", "Primary Use", "Trade-off"],
        ["ML-KEM (Kyber) • FIPS 203", "Module-Lattice", "Key encapsulation (TLS)", "Fast; larger keys than ECDH"],
        ["ML-DSA (Dilithium) • FIPS 204", "Module-Lattice", "Digital signatures", "Balanced speed; ~2.4 KB sigs"],
        ["SLH-DSA (SPHINCS+) • FIPS 205", "Stateless Hash", "Conservative sig backup", "Minimal math risk; larger & slower"],
    ]

    for r_idx, row in enumerate(table_data):
        for c_idx, val in enumerate(row):
            cell = tbl.cell(r_idx, c_idx)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.margin_left = Inches(0.16)
            cell.margin_right = Inches(0.12)
            cell.fill.solid()
            cell.fill.fore_color.rgb = C_SURFACE2 if r_idx == 0 else C_SURFACE
            p = cell.text_frame.paragraphs[0]
            run = p.add_run()
            run.text = val
            run.font.name = FONT_UI
            run.font.size = Pt(18)
            run.font.bold = (r_idx == 0 or c_idx == 0)
            if r_idx == 0:
                run.font.color.rgb = C_SKY
            elif c_idx == 0:
                run.font.color.rgb = C_TEXT
            else:
                run.font.color.rgb = C_TEXT2

    # =========================================================================
    # SLIDE 4: LEARNING 3/3 — HARVEST NOW, DECRYPT LATER & MIGRATION
    # =========================================================================
    s4 = prs.slides.add_slide(blank_layout)
    set_slide_bg(s4)
    add_header(s4, "Harvest Now, Decrypt Later & Migration", 4, "LEARNING • 3 OF 3")

    cards_s4 = [
        (
            "The Threat: Harvest Now, Decrypt Later",
            "Attackers can capture and store my encrypted traffic today, then decrypt it years later once quantum computers arrive. Long-lived secrets are already at risk.",
            C_WARN,
        ),
        (
            "Migration & Crypto-Agility",
            "I learned to inventory where RSA/ECC are used, enable hybrid key exchange (X25519 + ML-KEM), and abstract algorithms behind clean interfaces so keys can rotate.",
            C_SKY,
        ),
        (
            "What I Still Want to Learn",
            "I want to benchmark ML-KEM and ML-DSA in TLS 1.3 handshakes and test post-quantum signed audit logs inside browser-based SOC tools.",
            C_INDIGO,
        ),
    ]

    for idx, (ctitle, cbody, accent_col) in enumerate(cards_s4):
        top = Inches(1.22 + idx * 1.92)
        card = add_card(s4, MARGIN, top, CONTENT_W, Inches(1.68), border_color=C_BORDER)
        tb = s4.shapes.add_textbox(
            card.left + Inches(0.32),
            card.top + Inches(0.20),
            card.width - Inches(0.64),
            card.height - Inches(0.36),
        )
        tf = tb.text_frame
        tf.word_wrap = True
        p0 = tf.paragraphs[0]
        p0.space_after = Pt(6)
        r0 = p0.add_run()
        r0.text = ctitle
        r0.font.name = FONT_UI
        r0.font.size = Pt(20)
        r0.font.bold = True
        r0.font.color.rgb = accent_col

        p1 = tf.add_paragraph()
        p1.line_spacing = 1.2
        r1 = p1.add_run()
        r1.text = cbody
        r1.font.name = FONT_UI
        r1.font.size = Pt(18)
        r1.font.color.rgb = C_TEXT2

    # =========================================================================
    # SLIDE 5: PROJECT OVERVIEW — SENTINEX SOC WORKBENCH
    # =========================================================================
    s5 = prs.slides.add_slide(blank_layout)
    set_slide_bg(s5)
    add_header(s5, f"Project Overview: {project_name}", 5, "SOC WORKBENCH")

    ps_w = Inches(5.95)
    ps_h = Inches(1.48)
    prob_c = add_card(s5, MARGIN, Inches(1.12), ps_w, ps_h)
    sol_c = add_card(s5, MARGIN + ps_w + Inches(0.433), Inches(1.12), ps_w, ps_h)

    for c, title, col, desc in [
        (prob_c, "Problem", C_DANGER, "Log tools often require cloud uploads and emit noisy alerts hard to triage quickly."),
        (sol_c, "Solution", C_SUCCESS, "SENTINEX parses logs, maps MITRE ATT&CK rules, and drafts reports locally."),
    ]:
        tb = s5.shapes.add_textbox(c.left + Inches(0.28), c.top + Inches(0.16), c.width - Inches(0.56), c.height - Inches(0.26))
        tf = tb.text_frame
        tf.word_wrap = True
        p0 = tf.paragraphs[0]
        p0.space_after = Pt(5)
        r0 = p0.add_run()
        r0.text = title
        r0.font.name = FONT_UI
        r0.font.size = Pt(20)
        r0.font.bold = True
        r0.font.color.rgb = col
        p1 = tf.add_paragraph()
        p1.line_spacing = 1.15
        r1 = p1.add_run()
        r1.text = desc
        r1.font.name = FONT_UI
        r1.font.size = Pt(18)
        r1.font.color.rgb = C_TEXT2

    feat_box = s5.shapes.add_textbox(MARGIN, Inches(2.78), CONTENT_W, Inches(2.75))
    feat_tf = feat_box.text_frame
    feat_tf.word_wrap = True
    add_bullet_runs(
        feat_tf,
        [
            ("Analyst Auth Gate:", "SHA-256 credential hashing, session roles, and lockout protection."),
            ("Chunked Log Parser:", "Auto-detects Linux auth.log/secure and Apache/Nginx logs asynchronously."),
            ("MITRE Threat Engine:", "Correlates brute force, spraying, SQLi/XSS probes, and T1078 alerts."),
            ("AI SOC Copilot:", "Answers analyst queries in plain-English Markdown with firewall playbooks."),
            ("Incident Reports & Charts:", "HiDPI canvas charts, actor tables, CSV/JSON/MD, and print/PDF export."),
        ],
        font_size=18,
        space_after=8,
        bullet_color=C_SKY,
        lead_color=C_SKY,
    )

    chips = ["HTML5", "CSS3", "Vanilla JS", "HiDPI Canvas", "Pure-JS SHA-256", "Web Storage", "Zero Dependencies"]
    chip_gap = Inches(0.14)
    weights = [len(ch) + 6 for ch in chips]
    total_weight = sum(weights)
    avail_chip_w = CONTENT_W - chip_gap * (len(chips) - 1)
    chip_y = Inches(5.78)
    cx = MARGIN
    for i, label in enumerate(chips):
        cw = int(avail_chip_w * (weights[i] / total_weight))
        chip = add_card(s5, cx, chip_y, cw, Inches(0.50), border_color=C_BORDER, fill_color=C_SURFACE2, radius=0.14)
        ctf = chip.text_frame
        ctf.word_wrap = False
        ctf.margin_left = ctf.margin_right = Inches(0.06)
        ctf.vertical_anchor = MSO_ANCHOR.MIDDLE
        cp = ctf.paragraphs[0]
        cp.alignment = PP_ALIGN.CENTER
        cr = cp.add_run()
        cr.text = label
        cr.font.name = FONT_CODE
        cr.font.size = Pt(13)
        cr.font.bold = True
        cr.font.color.rgb = C_TEXT
        cx += cw + chip_gap

    arch_tb = s5.shapes.add_textbox(MARGIN, Inches(6.50), CONTENT_W, Inches(0.45))
    arch_tf = arch_tb.text_frame
    arch_tf.word_wrap = False
    ap = arch_tf.paragraphs[0]
    ar = ap.add_run()
    ar.text = "Architecture: Auth & Collector → Chunked Parser → MITRE & AI Copilot → HiDPI Charts & Reports"
    ar.font.name = FONT_UI
    ar.font.size = Pt(18)
    ar.font.color.rgb = C_MUTED

    # =========================================================================
    # SLIDE 6: CORE IMPLEMENTATION & IDE
    # =========================================================================
    s6 = prs.slides.add_slide(blank_layout)
    set_slide_bg(s6)
    add_header(s6, "Core Implementation & IDE", 6, "CORE ENGINE")

    snip_parser = extract_snippet("parser.js", 261, 267, "// parser.js — computeSeverity()")
    snip_soc = extract_snippet("soc-engine.js", 42, 53, "// soc-engine.js — determineKillChain()")

    code_w = Inches(6.60)
    c1 = add_card(s6, MARGIN, Inches(1.12), code_w, Inches(2.12), border_color=C_BORDER, fill_color=C_SURFACE, radius=0.03)
    c2 = add_card(s6, MARGIN, Inches(3.38), code_w, Inches(3.84), border_color=C_BORDER, fill_color=C_SURFACE, radius=0.03)

    for box, code_text in [(c1, snip_parser), (c2, snip_soc)]:
        tb = s6.shapes.add_textbox(box.left + Inches(0.22), box.top + Inches(0.16), box.width - Inches(0.44), box.height - Inches(0.28))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_top = tf.margin_bottom = tf.margin_left = tf.margin_right = 0
        for li, line in enumerate(code_text.splitlines()):
            p = tf.paragraphs[0] if li == 0 else tf.add_paragraph()
            p.space_before = Pt(0)
            p.space_after = Pt(1)
            p.line_spacing = 1.08
            r = p.add_run()
            r.text = line
            r.font.name = FONT_CODE
            r.font.size = Pt(12)
            r.font.bold = (li == 0)
            r.font.color.rgb = C_SKY if li == 0 else C_TEXT2

    ide_x = MARGIN + code_w + Inches(0.30)
    ide_w = SLIDE_W - MARGIN - ide_x
    add_image_box(
        s6,
        "assets/bob_screenshot.png",
        ide_x,
        Inches(1.42),
        ide_w,
        Inches(4.55),
        "IBM Bob IDE showing SENTINEX index.html source code",
        "IBM Bob IDE Screenshot",
    )

    cap6 = s6.shapes.add_textbox(ide_x, Inches(6.18), ide_w, Inches(0.50))
    cap6_tf = cap6.text_frame
    cp6 = cap6_tf.paragraphs[0]
    cp6.alignment = PP_ALIGN.CENTER
    cr6 = cp6.add_run()
    cr6.text = "Built using IBM Bob"
    cr6.font.name = FONT_UI
    cr6.font.size = Pt(18)
    cr6.font.color.rgb = C_MUTED

    # =========================================================================
    # SLIDE 7: PROJECT OUTPUT — FRONTEND UI (2x2 Grid of assets/output_*.png)
    # =========================================================================
    s7 = prs.slides.add_slide(blank_layout)
    set_slide_bg(s7)
    add_header(s7, "Project Output: Frontend UI", 7, "FRONTEND OUTPUT")

    output_specs = [
        ("assets/output_1_overview.png", "Security Overview Dashboard (Auth Log)", "SENTINEX Security Overview dashboard analyzing sample-auth.log"),
        ("assets/output_2_threat_analysis.png", "AI Threat Analysis & Copilot", "SENTINEX AI Threat Analysis view with MITRE ATT&CK rules and Copilot"),
        ("assets/output_3_incident_report.png", "Automated Incident Report", "SENTINEX auto-generated SOC incident report INC-2026-4997"),
        ("assets/output_4_apache_overview.png", "Apache / Nginx Web Log Analysis", "SENTINEX Overview dashboard analyzing Apache access logs"),
    ]
    known_out = {Path(x[0]).name for x in output_specs}
    for extra_out in sorted(ASSETS_DIR.glob("output_*.png")):
        if extra_out.name not in known_out:
            label = extra_out.stem.replace("output_", "").replace("_", " ").title()
            output_specs.append((f"assets/{extra_out.name}", label, f"SENTINEX output screenshot {label}"))

    render_grid_slides(prs, blank_layout, s7, output_specs, slide_title="Project Output: Frontend UI", module_tag="FRONTEND OUTPUT", start_slide_num=7, max_per_slide=4)

    # =========================================================================
    # SLIDE 8: GITHUB REPOSITORY
    # =========================================================================
    s8 = prs.slides.add_slide(blank_layout)
    set_slide_bg(s8)
    add_header(s8, "GitHub Repository", 8, "SOURCE REPO")

    add_image_box(
        s8,
        "assets/github.png",
        Inches(1.15),
        Inches(1.18),
        Inches(11.033),
        Inches(5.15),
        f"GitHub repository screenshot for {github_url}",
        "GitHub Repository Screenshot",
    )

    url_box = s8.shapes.add_textbox(MARGIN, Inches(6.48), CONTENT_W, Inches(0.60))
    utf = url_box.text_frame
    up = utf.paragraphs[0]
    up.alignment = PP_ALIGN.CENTER
    ur = up.add_run()
    ur.text = github_url
    ur.font.name = FONT_UI
    ur.font.size = Pt(20)
    ur.font.bold = True
    ur.font.underline = True
    ur.font.color.rgb = C_SKY
    ur.hyperlink.address = github_url

    # =========================================================================
    # SLIDE 9: MORE PICTURES — FRONTEND VIEWS
    # SLIDE 10: MORE PICTURES — BACKEND / CORE ENGINE
    # =========================================================================
    frontend_extra_specs = [
        ("assets/extra_1_login_gate.png", "Frontend: Analyst Login Portal", "SENTINEX frontend analyst sign-in gate with custom branding"),
        ("assets/extra_2_log_collector.png", "Frontend: Multi-Source Log Collector", "SENTINEX frontend live telemetry collector and buffer ingestion UI"),
        ("assets/extra_5_threat_actors.png", "Frontend: Threat Actors Console", "SENTINEX frontend ranked hostile source IPs table"),
        ("assets/extra_6_event_stream.png", "Frontend: Searchable Event Stream", "SENTINEX frontend filterable parsed event log table"),
    ]

    backend_extra_specs = [
        ("assets/extra_3_ide_auth.png", "Backend: SHA-256 Auth Engine (auth.js)", "IBM Bob IDE displaying client-side SHA-256 authentication logic in auth.js"),
        ("assets/extra_8_soc_engine.png", "Backend: MITRE Threat Engine (soc-engine.js)", "MITRE ATT&CK threat correlation engine source in soc-engine.js"),
        ("assets/extra_4_diagnostics.png", "Backend: Parser & Schema Diagnostics", "SENTINEX built-in parser diagnostics and schema validation suite"),
        ("assets/extra_7_unit_tests.png", "Backend: Engine Unit Tests (30/30 Pass)", "Automated unit test runner verifying auth, parser, and SOC engines"),
    ]

    # Pick up any additional unexpected extra_*.png beyond the 8 curated ones
    curated_extra = {Path(x[0]).name for x in (frontend_extra_specs + backend_extra_specs)}
    for p in sorted(ASSETS_DIR.glob("extra_*.png")):
        if p.name not in curated_extra:
            label = p.stem.replace("extra_", "").replace("_", " ").title()
            frontend_extra_specs.append((f"assets/{p.name}", label, f"SENTINEX screenshot {label}"))

    s9 = prs.slides.add_slide(blank_layout)
    set_slide_bg(s9)
    add_header(s9, "More Pictures: Frontend Views", 9, "FRONTEND UI")
    render_grid_slides(prs, blank_layout, s9, frontend_extra_specs, slide_title="More Pictures: Frontend Views", module_tag="FRONTEND UI", start_slide_num=9, max_per_slide=6)

    s10 = prs.slides.add_slide(blank_layout)
    set_slide_bg(s10)
    add_header(s10, "More Pictures: Backend & Core Engine", len(prs.slides), "BACKEND ENGINE")
    render_grid_slides(prs, blank_layout, s10, backend_extra_specs, slide_title="More Pictures: Backend & Core Engine", module_tag="BACKEND ENGINE", start_slide_num=len(prs.slides), max_per_slide=6)

    total = len(prs.slides)
    for idx, sl in enumerate(prs.slides, 1):
        for sh in sl.shapes:
            if sh.has_text_frame and re.fullmatch(r"\d+\s*/\s*\d+", sh.text_frame.text.strip()):
                sh.text_frame.paragraphs[0].runs[0].text = f"{idx} / {total}"

    prs.save(str(OUT_PPTX))
    print(f"Generated: {OUT_PPTX} ({total} slides)")
    return total


if __name__ == "__main__":
    build_deck()
    if MISSING_ASSETS:
        print("Missing assets left as labelled empty frames:")
        for m in sorted(set(MISSING_ASSETS)):
            print(" -", m)
