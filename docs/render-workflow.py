"""Rebuild the original BranchMint workflow animation (documentation only).
Requires Pillow; Windows Segoe UI fonts or DejaVu Sans on Linux.
No network, external assets or project data.
"""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
import math

OUT = Path(__file__).resolve().parent / "assets" / "workflow.gif"
W, H = 1000, 560
def font(size, bold=False):
    candidates = [Path("C:/Windows/Fonts") / ("segoeuib.ttf" if bold else "segoeui.ttf"),
                  Path("/usr/share/fonts/truetype/dejavu") / ("DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf")]
    return ImageFont.truetype(str(next(p for p in candidates if p.exists())), size)
F = {k:font(s,b) for k,s,b in [("small",13,False),("label",14,True),("body",19,False),("headline",32,True),("brand",23,True),("node",16,True),("number",15,True)]}
INK="#eaf8f4"; MUTED="#a7c5c0"; MINT="#78e3b9"; AMBER="#ffd29a"; BG="#112e33"
nodes=[("01","Choose branch"),("02","Scan"),("03","Approve"),("04","Prepare + test"),("05","Review + apply")]
steps=[
 (0,"Start with the right branch","Select a local Git repository and its exact branch.","No checkout switch. No cloud repository copy.","LOCAL  /  0 LLM tokens"),
 (1,"Rust checks real package versions","Read package.json + npm lockfile; compare allowed releases.","Record the result locally. Public npm lookups need permission.","LOCAL  /  0 LLM tokens"),
 (2,"You choose exactly what changes","Select package IDs and target versions; approve the signed plan.","Ignore the rest. No package upgrades from a chat tool alone.","HUMAN  /  0 LLM tokens"),
 (3,"Prepare in isolation, then validate","Run authorized npm resolution and baseline / updated checks.","If checks pass, continue to local review. If not, stop.","LOCAL  /  0 LLM tokens"),
 (3,"Only if a compatibility repair is needed","A connected AI host may inspect scoped context and draft a minimal fix.","Human reviews the candidate; Rust revalidates it before apply.","OPTIONAL AI  /  host tokens"),
 (4,"Apply only verified changes","Review and confirm the exact files in the selected worktree.","No automatic commit, push or deploy. Save check history locally.","LOCAL  /  0 LLM tokens"),
 (4,"Keep your team informed, optionally","The local worker checks configured intervals and deduplicates reports.","Authorized recipients may receive status; no BranchMint cloud backend.","LOCAL  /  0 LLM tokens"),
]
def line(d, p, color, width=2): d.line(p,fill=color,width=width)
def text(d, xy, val, f, fill=INK): d.text(xy,val,font=F[f],fill=fill)
def rect(d, xy, radius, fill, outline=None, width=1): d.rounded_rectangle(xy,radius=radius,fill=fill,outline=outline,width=width)
def arrow(d, x1,y,x2,active,t):
    c=MINT if active else "#46636a"; line(d,[(x1,y),(x2,y)],c,3)
    d.polygon([(x2,y),(x2-8,y-5),(x2-8,y+5)],fill=c)
    if active: x=x1+(x2-x1-8)*t; d.ellipse((x-4,y-4,x+4,y+4),fill=INK)
def build(si,t):
    im=Image.new("RGB",(W,H),BG);d=ImageDraw.Draw(im)
    for y in range(H):
        p=y/H; d.line((0,y,W,y),fill=(int(15+8*p),int(42+18*p),int(46+13*p)))
    for x in range(0,W,32): line(d,[(x,0),(x,H)],"#19383b")
    for y in range(0,H,32): line(d,[(0,y),(W,y)],"#19383b")
    rect(d,(28,24,64,60),10,"#79dfb7");line(d,[(37,35),(37,45),(43,51),(50,45),(50,34)],"#164b3e",3)
    line(d,[(37,41),(50,34)],"#164b3e",3)
    text(d,(77,25),"BranchMint","brand");text(d,(77,51),"HOW THE LOCAL ENGINE WORKS","small",MUTED)
    rect(d,(773,29,970,57),14,"#1d5148");text(d,(790,34),"LOCAL-FIRST PIPELINE","label",MINT)
    idx,title,body,extra,chip=steps[si]
    start=29; nw=164; gap=31; y=103
    for i,(num,label) in enumerate(nodes):
        x=start+i*(nw+gap); active=i==idx; done=i<idx
        rect(d,(x,y,x+nw,y+82),14,"#22594f" if active else "#1d3d43",MINT if active else "#46636a",2 if active else 1)
        text(d,(x+13,y+11),num,"number",MINT if active or done else MUTED)
        text(d,(x+13,y+42),label,"node",INK if active or done else MUTED)
        if i<4: arrow(d,x+nw+4,y+41,x+nw+gap-4,i==idx-1,t)
    # An optional, explicitly separate AI branch, below the prepare/test gate.
    x=29+3*(nw+gap)+nw//2; y2=207
    color=AMBER if si==4 else "#6c7d76"
    line(d,[(x,y+82),(x,y2+15),(x-22,y2+15)],color,2)
    d.polygon([(x-22,y2+15),(x-15,y2+10),(x-15,y2+20)],fill=color)
    rect(d,(492,207,710,244),12,"#473c36" if si==4 else "#233e42",color,1)
    text(d,(506,215),"OPTIONAL REPAIR / AI","label",AMBER if si==4 else MUTED)
    # Main explanation card retains a fixed layout; text is readable at GitHub width.
    rect(d,(29,270,971,492),22,"#1a4145","#3c6768",1)
    chipcolor=AMBER if si==4 else MINT
    rect(d,(48,292,352 if si==4 else 278,324),15,"#493e35" if si==4 else "#22594f")
    text(d,(61,298),chip,"label",chipcolor)
    text(d,(48,342),title,"headline")
    text(d,(48,398),body,"body",INK)
    text(d,(48,436),extra,"body",MUTED)
    for i in range(len(steps)):
        x=29+i*38;rect(d,(x,520,x+30,526),3,MINT if i==si else "#49696d")
    text(d,(763,512),f"STEP {si+1} / {len(steps)}","label",MINT)
    return im
frames=[];times=[]
for i in range(len(steps)):
    for k in range(6):
        frames.append(build(i,k/5).quantize(colors=128));times.append(110 if k<5 else 3200)
frames[0].save(OUT,save_all=True,append_images=frames[1:],loop=0,duration=times,optimize=True,disposal=2)
with Image.open(OUT) as g:
    assert g.size==(W,H) and g.n_frames>=len(steps)
print(f"{OUT.name}: {OUT.stat().st_size:,} bytes; {len(frames)} source frames")
