"""Create an original product showcase from the real BranchMint sample UI."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont, ImageFilter
import math
ROOT=Path(__file__).resolve().parent
ASSETS=ROOT/"assets" if (ROOT/"assets").exists() else ROOT.parent.parent/"docs"/"assets"
OUT=ROOT/"showcase.png" if ROOT.name=="target" else ASSETS/"showcase.png"
W,H=1440,990
def font(s,b=False):
    paths=[Path("C:/Windows/Fonts")/("segoeuib.ttf" if b else "segoeui.ttf"),Path("/usr/share/fonts/truetype/dejavu")/("DejaVuSans-Bold.ttf" if b else "DejaVuSans.ttf")]
    return ImageFont.truetype(str(next(p for p in paths if p.exists())),s)
def rounded(im, size, radius):
    im=im.resize(size,Image.Resampling.LANCZOS).convert("RGBA")
    m=Image.new("L",size,0);ImageDraw.Draw(m).rounded_rectangle((0,0,size[0]-1,size[1]-1),radius,fill=255);im.putalpha(m)
    return im
def shadow(canvas, box, rad=25, blur=25):
    s=Image.new("RGBA",canvas.size);d=ImageDraw.Draw(s);x,y,w,h=box
    d.rounded_rectangle((x+5,y+15,x+w+5,y+h+15),rad,fill=(0,0,0,140))
    canvas.alpha_composite(s.filter(ImageFilter.GaussianBlur(blur)))
bg=Image.new("RGB",(W,H));px=bg.load()
for y in range(H):
    for x in range(W):
        glow=max(0,1-math.hypot((x-1030)/1000,(y-360)/750))
        px[x,y]=(int(13+17*glow),int(34+60*glow),int(39+47*glow))
base=bg.convert("RGBA");grid=Image.new("RGBA",base.size);d=ImageDraw.Draw(grid)
for x in range(0,W,48): d.line((x,0,x,H),fill=(255,255,255,12))
for y in range(0,H,48): d.line((0,y,W,y),fill=(255,255,255,12))
base.alpha_composite(grid);d=ImageDraw.Draw(base)
# Keep grid subdued; native screenshot is the focal point.
# Rounded brand mark, consistent with the actual portal.
mark=Image.open(ASSETS/"dashboard-light.png").convert("RGB").crop((25,32,68,76))
base.alpha_composite(rounded(mark,(58,58),17),(58,52));d=ImageDraw.Draw(base)
d.text((136,51),"BranchMint",font=font(36,True),fill="#f6fff9")
d.text((139,96),"BY CODESMITH",font=font(14,True),fill="#a5ebd0")
d.text((58,137),"Stay fresh. Stay in control.",font=font(52,True),fill="#f4fff9")
d.text((60,209),"The exact branch. The exact versions. Only what you approve.",font=font(23),fill="#badbd4")
# Desktop: screenshot crop preserves the actual report and the explicit demo banner.
desktop=Image.open(ASSETS/"dashboard-dark.png").convert("RGB").crop((0,0,1440,884))
x,y,w,h=175,270,1090,669
shadow(base,(x,y,w,h))
frame=Image.new("RGBA",(w,h),"#1c282d");fd=ImageDraw.Draw(frame)
fd.rounded_rectangle((0,0,w-1,h-1),20,fill="#202e35",outline="#557271",width=2)
for j,c in enumerate(("#f38d7c","#f4cf85","#74d6af")): fd.ellipse((19+j*16,12,29+j*16,22),fill=c)
fd.text((w//2-68,7),"BranchMint Preview",font=font(14),fill="#bdd2d1")
shot=rounded(desktop,(w-12,h-42),12);frame.alpha_composite(shot,(6,34))
base.alpha_composite(rounded(frame,(w,h),20),(x,y))

d=ImageDraw.Draw(base)
d.text((62,952),"Actual BranchMint desktop portal  ·  Sample data",font=font(17),fill="#d0ebe4")
base.convert("RGB").save(OUT,optimize=True)
print(OUT.name,OUT.stat().st_size)
