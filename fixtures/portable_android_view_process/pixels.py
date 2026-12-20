"""Pinned Windows host raster and real GLES pbuffer readback of SVG guest glyph rows."""
import ctypes as ct
import hashlib
import os
from pathlib import Path
import runpy
import sys

HERE=Path(__file__).resolve().parent
SIZE=512
N=SIZE*SIZE


def sha(b): return hashlib.sha256(b).hexdigest()


def helpers():
    m=runpy.run_path(str(HERE.parent/"resource_text_gles"/"probe.py"))
    # Existing known host renderer is square: its shader uses actual viewport
    # pixel positions and samples unchanged R8 coverage. Switch extent only.
    globals_=m["capture"].__globals__
    globals_.update(SIZE=SIZE,N=N)
    return m


def layout(rows,m,font):
    image=m["Image"].new("L",(SIZE,SIZE),0)
    painter=m["ImageDraw"].Draw(image)
    for n,text in enumerate(rows):
        y=12+26*n
        left, top, right, bottom=painter.textbbox((6,y),text,font=font)
        m["need"](0<=left<=right<SIZE and 0<=top<=bottom<SIZE,"glyph would clip")
        painter.text((6,y),text,font=font,fill=255)
    return image


def render(frames,mask_pins):
    """Each frame's actual rows come from the process's decoded XML, not references."""
    h=helpers()
    need=h["need"]
    need(sys.platform=="win32" and ct.sizeof(ct.c_void_p)==8,"Windows x64 only")
    FONT,FONT_PIN=h["FONT"],h["FONT_PIN"]
    need(sha(h["checked_file"](FONT,4*1024*1024))==FONT_PIN,"pinned font changed")
    font=h["ImageFont"].truetype(str(FONT),22,layout_engine=h["ImageFont"].Layout.BASIC)
    prepared={}
    negatives=[]
    for key,item in frames.items():
        expected=item["reference_rows"]
        observed=item["actual_rows"]
        actual,reference=layout(observed,h,font),layout(expected,h,font)
        pin=mask_pins[key]
        need(sha(actual.tobytes())==sha(reference.tobytes())==pin,f"pixel mask differs: {key}")
        for alt_name,alt in [(k,v["reference_rows"]) for k,v in frames.items() if k!=key]+[("blank",[""])]:
            digest=sha(layout(alt,h,font).tobytes())
            need(digest!=pin,"wrong label mask passed")
            negatives.append({"frame":key,"replacement":alt_name})
        prepared[key]=(item,actual,reference)

    ctx=h["egl_helpers"]()
    host=ctx.host
    kernel=ct.WinDLL("kernel32.dll",winmode=host.SYSTEM32)
    need(host.bind(kernel,"SetDefaultDllDirectories",ct.c_int,host.U)(host.USER_DIRS|host.SYSTEM32),
         "could not restrict library loader")
    paths=[host.trusted_dll(n) for n in host.PINNED]
    output,images={},{}
    with os.add_dll_directory(str(host.ANGLE)):
        egl,gl=[ct.WinDLL(str(p),winmode=host.DLL_LOAD_DIR|host.SYSTEM32) for p in paths]
        for handle,p in zip((egl,gl),paths):
            host.angle_paths(kernel,handle,p)
        with ctx.pbuffer(egl,gl) as renderer:
            for key,(item,actual,reference) in prepared.items():
                frame=h["capture"](ctx,gl,actual)
                data=frame.tobytes()
                need(data==h["rgba"](reference) and len(data)==N*4,"full RGBA8 readback differs")
                need(sha(frame.getchannel("R").tobytes())==mask_pins[key],"readback red mask differs")
                images[f"readback-{key}.png"]=frame
                output[key]={"source_svg_sha256":item["source_svg_sha256"],"rows":item["actual_rows"],
                             "verified_pixels":N,"verified_rgba_bytes":len(data),
                             "readback_rgba_sha256":sha(data),"mask_sha256":mask_pins[key]}
    return {"scope":"Actual SVG-derived guest label through Windows font and hardware GLES; not native Android TextView layout",
            "visible_window":False,"renderer":renderer,"font_sha256":FONT_PIN,"font":FONT.name,
            "angle_sha256":host.PINNED,"pillow":h["pil_version"],
            "freetype":h["features"].version_module("freetype2"),
            "host_shader_sha256":{"vertex":sha(h["VERT"]),"fragment":sha(h["FRAG"])},"frames":output,
            "different_label_controls":negatives},images
