# sb_signer.py — SignBoot v12: ky lai IPA bang chung chi Development (tu chu).
#
# Luong (theo zsign / ldid / isign, mo ta cong khai):
#   1) Giai nen IPA (zip) -> Payload/*.app
#   2) Chep embedded.mobileprovision moi vao .app/
#   3) Doc Entitlements tu provision (plist XML trong file CMS) -> ghi
#      vao .app/archived-expanded-entitlements.xcent
#   4) Voi moi Mach-O trong .app (chinh + Frameworks + PlugIns, trong
#      ra ngoai): parse FAT/Mach-O 64-bit, dung lai CodeDirectory
#      v0x20100 (SHA-256, page 4096), hash cac slot dac biet
#      (1=Info.plist, 2=Requirements, 5=Entitlements), ky CMS bang
#      openssl, rap superblob, gan vao LC_CODE_SIGNATURE, roi tu
#      kiem tra lai bang cach doc lai + tinh lai hash + openssl cms
#      -verify. Sai o buoc nao cung BAO LOI RO, khong xuat IPA gia.
#   5) Dong goi lai thanh IPA da ky.
#
# GHI CHU THAN THAT: code nay da tu test offline tren Mach-O tao bang
# tay + mock (xem signboot.py --selftest), nhung CHUA test tren IPA
# SignDev that / iPhone that. Lan chay dau tren may that co the loi
# o FAT nhieu arch, LC_CODE_SIGNATURE o vi tri la, hoac CMS cua openssl
# — gui log lai de sua. Khong dung zsign / ESign / SideStore o day.

import hashlib
import os
import plistlib
import shutil
import struct
import subprocess
import tempfile
import zipfile

try:
    from .sb_common import SignBootError, log, ok, warn
except ImportError:  # chay doc lap khi test
    from sb_common import SignBootError, log, ok, warn

PAGE_SIZE = 4096
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSSLOT_INFOSLOT = 1
CSSLOT_REQUIREMENTS = 2
CSSLOT_ENTITLEMENTS = 5

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_SPLIT_INFO = 0x1E
LC_SEGMENT_64 = 0x19
LC_ENCRYPTION_INFO = 0x20
LC_ENCRYPTION_INFO_64 = 0x21
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_DYLIB_CODE_SIGN_DRS = 0x2B
LC_LINKEDIT_DATA = 0x2C
LC_DYLD_EXPORTS_TRIE = 0x33
LC_DYLD_CHAINED_FIXUPS = 0x34
LC_DYLD_FIXUPS = 0x35

_LINKEDIT_DATA_CMDS = {LC_LINKEDIT_DATA, LC_DYLD_EXPORTS_TRIE,
                       LC_DYLD_CHAINED_FIXUPS, LC_DYLD_FIXUPS,
                       LC_SEGMENT_SPLIT_INFO, LC_DYLIB_CODE_SIGN_DRS}
_CD_HEADER_SIZE = 52  # CodeDirectory v0x20100: 9 u32 + 4 byte + 3 u32


def _parse_provision_entitlements(prov_data):
    """Trich plist XML trong file .mobileprovision (CMS) -> Entitlements dict."""
    start = prov_data.find(b"<?xml")
    end = prov_data.find(b"</plist>")
    if start < 0 or end < 0:
        raise SignBootError("Khong doc duoc plist trong .mobileprovision")
    plist = plistlib.loads(prov_data[start:end + len(b"</plist>")])
    return plist.get("Entitlements") or {}


def _provision_team_id(prov_data):
    start = prov_data.find(b"<?xml")
    end = prov_data.find(b"</plist>")
    if start < 0 or end < 0:
        return ""
    plist = plistlib.loads(prov_data[start:end + len(b"</plist>")])
    teams = plist.get("TeamIdentifier") or []
    if teams:
        return str(teams[0])
    return str(plist.get("TeamName") or "")


def _sha256(data):
    return hashlib.sha256(data).digest()


def _align_up(n, a):
    return (n + a - 1) // a * a


# ---------------------------------------------------------------- Mach-O parse

def _parse_header(data):
    """Tra (is_64, ncmds, sizeofcmds). Chi ho tro Mach-O 64-bit little-endian."""
    if len(data) < 32:
        raise SignBootError("File Mach-O qua ngan (%d byte)" % len(data))
    (magic,) = struct.unpack_from("<I", data, 0)
    if magic != MH_MAGIC_64:
        raise SignBootError("Khong phai Mach-O 64-bit (magic 0x%08x)" % magic)
    _cputype, _sub, _ftype, ncmds, sizeofcmds = struct.unpack_from("<IIIII", data, 4)
    return True, ncmds, sizeofcmds


def _walk_commands(data):
    """Tra list dict {cmd, cmdsize, offset} cho cac load command."""
    _is64, ncmds, _sizeof = _parse_header(data)
    cmds = []
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            raise SignBootError("Load command vuot qua dau file")
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > len(data):
            raise SignBootError("Load command hong (cmd=0x%x size=%d)" % (cmd, cmdsize))
        cmds.append({"cmd": cmd, "cmdsize": cmdsize, "offset": off})
        off += cmdsize
    return cmds


def _find_cmd(cmds, cmd):
    for c in cmds:
        if c["cmd"] == cmd:
            return c
    return None


def _referenced_offsets(data, cmds):
    """Cac file offset ma load command tro toi (>= 32+sizeofcmds)."""
    offs = []
    for c in cmds:
        o = c["offset"]
        cmd = c["cmd"]
        if cmd == LC_SEGMENT_64:
            fileoff, filesize = struct.unpack_from("<QQ", data, o + 40)
            if fileoff:
                offs.append(fileoff)
            nsects = struct.unpack_from("<I", data, o + 64)[0]
            for i in range(nsects):
                so = o + 72 + i * 80
                sec_off = struct.unpack_from("<Q", data, so + 48)[0]
                if sec_off:
                    offs.append(sec_off)
        elif cmd == LC_SEGMENT:
            fileoff, filesize = struct.unpack_from("<II", data, o + 36)
            if fileoff:
                offs.append(fileoff)
            nsects = struct.unpack_from("<I", data, o + 60)[0]
            for i in range(nsects):
                so = o + 56 + i * 68
                sec_off = struct.unpack_from("<I", data, so + 40)[0]
                if sec_off:
                    offs.append(sec_off)
        elif cmd == LC_SYMTAB:
            symoff, stroff = struct.unpack_from("<II", data, o + 8)[0], struct.unpack_from("<I", data, o + 16)[0]
            if symoff:
                offs.append(symoff)
            if stroff:
                offs.append(stroff)
        elif cmd == LC_DYSYMTAB:
            for idx in (6, 8, 10, 12, 14, 16):
                v = struct.unpack_from("<I", data, o + 8 + idx * 4)[0]
                if v:
                    offs.append(v)
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            for f in (8, 16, 24, 32, 40):
                v = struct.unpack_from("<I", data, o + f)[0]
                if v:
                    offs.append(v)
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64,
                     LC_CODE_SIGNATURE, LC_FUNCTION_STARTS, LC_DATA_IN_CODE):
            v = struct.unpack_from("<I", data, o + 8)[0]
            if v:
                offs.append(v)
        elif cmd in _LINKEDIT_DATA_CMDS:
            v = struct.unpack_from("<I", data, o + 8)[0]
            if v:
                offs.append(v)
    return offs


def _adjust_offsets(buf, cmds, insert_pos, delta):
    """Doi tat ca file offset >= insert_pos them delta (khi chen 16 byte
    vao giua header va du lieu). buf la bytearray, cmds la list cu."""
    def _adj(off, size=4):
        if size == 4:
            v = struct.unpack_from("<I", buf, off)[0]
            if v >= insert_pos:
                struct.pack_into("<I", buf, off, v + delta)
        else:
            v = struct.unpack_from("<Q", buf, off)[0]
            if v >= insert_pos:
                struct.pack_into("<Q", buf, off, v + delta)

    for c in cmds:
        o = c["offset"]
        cmd = c["cmd"]
        if cmd == LC_SEGMENT_64:
            fileoff = struct.unpack_from("<Q", buf, o + 40)[0]
            filesize = struct.unpack_from("<Q", buf, o + 48)[0]
            if fileoff >= insert_pos:
                struct.pack_into("<Q", buf, o + 40, fileoff + delta)
            elif fileoff < insert_pos < fileoff + filesize:
                struct.pack_into("<Q", buf, o + 48, filesize + delta)
            nsects = struct.unpack_from("<I", buf, o + 64)[0]
            for i in range(nsects):
                _adj(o + 72 + i * 80 + 48, 8)
        elif cmd == LC_SEGMENT:
            fileoff = struct.unpack_from("<I", buf, o + 36)[0]
            filesize = struct.unpack_from("<I", buf, o + 40)[0]
            if fileoff >= insert_pos:
                struct.pack_into("<I", buf, o + 36, fileoff + delta)
            elif fileoff < insert_pos < fileoff + filesize:
                struct.pack_into("<I", buf, o + 40, filesize + delta)
            nsects = struct.unpack_from("<I", buf, o + 60)[0]
            for i in range(nsects):
                _adj(o + 56 + i * 68 + 40, 4)
        elif cmd == LC_SYMTAB:
            _adj(o + 8)
            _adj(o + 16)
        elif cmd == LC_DYSYMTAB:
            for idx in (6, 8, 10, 12, 14, 16):
                _adj(o + 8 + idx * 4)
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            for f in (8, 16, 24, 32, 40):
                _adj(o + f)
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64,
                     LC_CODE_SIGNATURE, LC_FUNCTION_STARTS, LC_DATA_IN_CODE):
            _adj(o + 8)
        elif cmd in _LINKEDIT_DATA_CMDS:
            _adj(o + 8)


def _insert_code_signature_cmd(data):
    """Chen lenh LC_CODE_SIGNATURE (16 byte) vao cuoi load commands.
    Tra (data_moi, cmd_offset). Dung khoang trong neu du, khong thi
    dich toan bo du lieu sau header sang phai 16 byte + sua offset."""
    _is64, ncmds, sizeofcmds = _parse_header(data)
    cmds = _walk_commands(data)
    pos = 32 + sizeofcmds
    refs = [o for o in _referenced_offsets(data, cmds) if o >= pos]
    first_data = min(refs) if refs else len(data)
    slack = first_data - pos
    if slack >= 16:
        buf = bytearray(data)
        # Header Mach-O 64: magic(0) cputype(4) subtype(8) filetype(12)
        # ncmds(16) sizeofcmds(20) flags(24) reserved(28)
        struct.pack_into("<I", buf, 16, ncmds + 1)
        struct.pack_into("<I", buf, 20, sizeofcmds + 16)
        struct.pack_into("<II", buf, pos, LC_CODE_SIGNATURE, 16)
        struct.pack_into("<II", buf, pos + 8, 0, 0)  # dataoff/datasize: dien sau
        return bytes(buf), pos
    # Khong du cho trong: dich du lieu
    buf = bytearray(data[:pos]) + bytearray(16) + bytearray(data[pos:])
    _adjust_offsets(buf, cmds, pos, 16)
    struct.pack_into("<I", buf, 16, ncmds + 1)
    struct.pack_into("<I", buf, 20, sizeofcmds + 16)
    struct.pack_into("<II", buf, pos, LC_CODE_SIGNATURE, 16)
    struct.pack_into("<II", buf, pos + 8, 0, 0)
    return bytes(buf), pos


# ---------------------------------------------------------------- CodeDirectory

def _build_code_directory(data, code_limit, identifier, team_id,
                          entitlements_data, info_plist_data):
    """Xay CodeDirectory v0x20100. Tra bytes.
    Slot dac biet: 1=hash Info.plist, 2=hash blob Requirements,
    5=hash plist Entitlements (chi phan plist, khong tinh header blob)."""
    requirements = struct.pack(">III", CSMAGIC_REQUIREMENTS, 12, 0)
    zero = b"\x00" * 32
    special = {
        CSSLOT_INFOSLOT: _sha256(info_plist_data) if info_plist_data else zero,
        2: _sha256(requirements),
        3: zero,
        4: zero,
        CSSLOT_ENTITLEMENTS: _sha256(entitlements_data) if entitlements_data else zero,
    }
    n_special = 5
    n_code = (code_limit + PAGE_SIZE - 1) // PAGE_SIZE
    ident = identifier.encode("utf-8") + b"\x00"
    team = team_id.encode("utf-8") + b"\x00" if team_id else b""
    ident_offset = _CD_HEADER_SIZE
    team_offset = _CD_HEADER_SIZE + len(ident) if team else 0
    hash_offset = _CD_HEADER_SIZE + len(ident) + len(team)
    length = hash_offset + (n_special + n_code) * 32
    header = struct.pack(
        ">9I4B3I",
        CSMAGIC_CODEDIRECTORY, length, 0x20100, 0,
        hash_offset, ident_offset, n_special, n_code, code_limit,
        32, 2, 0, 12,
        0, 0, team_offset)
    out = bytearray(header) + ident + team
    for slot in range(n_special, 0, -1):
        out += special[slot]
    for i in range(n_code):
        # Page cuoi chi hash toi codeLimit (phan chu ky nam sau
        # codeLimit, cung page, KHONG duoc tinh vao hash).
        end = min((i + 1) * PAGE_SIZE, code_limit)
        out += _sha256(data[i * PAGE_SIZE:end])
    assert len(out) == length, "CodeDirectory length sai: %d != %d" % (len(out), length)
    return bytes(out)


def _cms_sign(codedir, cert_pem, key_pem, tmpdir):
    """Ky CodeDirectory bang openssl cms -> DER. Tra bytes CMS.
    Chu ky phai TACH RIENG (detached): CodeDirectory nam o superblob,
    CMS chi chua chu ky. `openssl cms -sign` MAC DINH da tao chu ky
    tach rieng (eContent ABSENT) — KHONG them -nodetach: flag do co
    nghia nguoc lai (opaque = NHUNG content vao trong CMS), amfid
    tren iPhone khong chap nhan dang do. Da kiem chung bang
    `openssl cms -cmsout -print` (eContent <ABSENT>) + test detach
    o selftest_signer."""
    cd_path = os.path.join(tmpdir, "codedir.bin")
    cms_path = os.path.join(tmpdir, "cms.der")
    with open(cd_path, "wb") as f:
        f.write(codedir)
    try:
        r = subprocess.run(
            ["openssl", "cms", "-sign", "-binary", "-nosmimecap",
             "-md", "sha256", "-outform", "DER",
             "-signer", cert_pem, "-inkey", key_pem,
             "-in", cd_path, "-out", cms_path],
            capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        raise SignBootError(
            "Khong tim thay lenh openssl trong a-Shell — can cai openssl "
            "truoc khi ky. (SignDev dung Zsign nen khong can openssl.)")
    if r.returncode != 0:
        raise SignBootError("openssl cms -sign loi: %s" % (r.stderr or r.stdout)[:400])
    with open(cms_path, "rb") as f:
        return f.read()


def _build_superblob(codedir, entitlements_data, cms_data):
    """Rap superblob: CodeDirectory(0) + Requirements(2) +
    Entitlements(5, neu co) + CMS(0x10000)."""
    requirements = struct.pack(">III", CSMAGIC_REQUIREMENTS, 12, 0)
    blobs = [(0, codedir), (2, requirements)]
    if entitlements_data:
        ent_blob = struct.pack(">II", CSMAGIC_EMBEDDED_ENTITLEMENTS,
                               8 + len(entitlements_data)) + entitlements_data
        blobs.append((5, ent_blob))
    blobs.append((0x10000, cms_data))
    blobs.sort(key=lambda t: t[0])
    count = len(blobs)
    offset = 12 + 8 * count
    entries = []
    parts = []
    for typ, blob in blobs:
        offset = _align_up(offset, 8)
        entries.append((typ, offset))
        parts.append((offset, blob))
        offset += len(blob)
    total = offset
    out = bytearray(total)
    struct.pack_into(">III", out, 0, CSMAGIC_EMBEDDED_SIGNATURE, total, count)
    for i, (typ, off) in enumerate(entries):
        struct.pack_into(">II", out, 12 + i * 8, typ, off)
    for off, blob in parts:
        out[off:off + len(blob)] = blob
    return bytes(out)


# ---------------------------------------------------------------- Ky 1 Mach-O

def _update_linkedit(data, new_len):
    """Cap nhat __LINKEDIT filesize/vmsize sau khi them chu ky."""
    buf = bytearray(data)
    cmds = _walk_commands(bytes(buf))
    for c in cmds:
        if c["cmd"] != LC_SEGMENT_64:
            continue
        segname = bytes(buf[c["offset"] + 8:c["offset"] + 24]).split(b"\x00")[0]
        if segname != b"__LINKEDIT":
            continue
        fileoff = struct.unpack_from("<Q", buf, c["offset"] + 40)[0]
        filesize = struct.unpack_from("<Q", buf, c["offset"] + 48)[0]
        vmsize = struct.unpack_from("<Q", buf, c["offset"] + 32)[0]
        new_filesize = new_len - fileoff
        struct.pack_into("<Q", buf, c["offset"] + 48, new_filesize)
        if _align_up(new_filesize, 4096) > vmsize:
            struct.pack_into("<Q", buf, c["offset"] + 32,
                             _align_up(new_filesize, 4096))
    return bytes(buf)


def sign_macho_bytes(data, identifier, team_id, entitlements_data,
                     info_plist_data, cert_pem, key_pem, tmpdir):
    """Ky 1 Mach-O 64-bit (khong FAT). Tra bytes moi da ky."""
    cmds = _walk_commands(data)
    sig = _find_cmd(cmds, LC_CODE_SIGNATURE)
    if sig is not None:
        code_limit = struct.unpack_from("<I", data, sig["offset"] + 8)[0]
        if code_limit <= 0 or code_limit > len(data):
            raise SignBootError("LC_CODE_SIGNATURE cu hong (dataoff=%d)" % code_limit)
        data = data[:code_limit]
        sig_off = sig["offset"]
    else:
        data, sig_off = _insert_code_signature_cmd(data)
        code_limit = len(data)
    # Vong lap on dinh: CodeDirectory hash ca page 0, trong do co
    # LC_CODE_SIGNATURE (dataoff/datasize) va __LINKEDIT filesize.
    # CMS cua openssl co kich thuoc co dinh voi cung 1 cert/key, nen
    # chi can lap toi khi do dai superblob khong doi nua (thuong 2 lan).
    datasize_guess = 2048
    superblob = None
    for _ in range(5):
        buf = bytearray(data)
        struct.pack_into("<II", buf, sig_off + 8, code_limit, datasize_guess)
        buf = bytearray(_update_linkedit(bytes(buf), code_limit + datasize_guess))
        data = bytes(buf)
        codedir = _build_code_directory(data, code_limit, identifier, team_id,
                                        entitlements_data, info_plist_data)
        cms = _cms_sign(codedir, cert_pem, key_pem, tmpdir)
        superblob = _build_superblob(codedir, entitlements_data, cms)
        if len(superblob) == datasize_guess:
            break
        datasize_guess = len(superblob)
    else:
        raise SignBootError("Khong on dinh duoc kich thuoc superblob sau 5 lan lap")
    buf = bytearray(data)
    struct.pack_into("<II", buf, sig_off + 8, code_limit, len(superblob))
    buf = buf[:code_limit] + superblob
    buf = bytearray(_update_linkedit(bytes(buf), len(buf)))
    return bytes(buf)


def _parse_fat(data):
    """Tra list arch {cputype, subtype, offset, size, align} neu la FAT.
    FAT_MAGIC (0xCAFEBABE): cac truong big-endian. FAT_CIGAM
    (0xBEBAFECA): FAT little-endian, cac truong little-endian (v8.1:
    truoc day doc ca 2 dang bang big-endian nen file CIGAM bi doc sai
    offset/size)."""
    if len(data) < 8:
        return None
    (magic,) = struct.unpack_from(">I", data, 0)
    if magic == FAT_MAGIC:
        endian = ">"
    elif magic == FAT_CIGAM:
        endian = "<"
    else:
        return None
    (narch,) = struct.unpack_from(endian + "I", data, 4)
    archs = []
    for i in range(narch):
        o = 8 + i * 20
        ct, st, off, size, al = struct.unpack_from(endian + "IIIII", data, o)
        archs.append({"cputype": ct, "subtype": st, "offset": off,
                      "size": size, "align": al, "entry_off": o,
                      "endian": endian})
    return archs


def sign_fat_bytes(data, identifier, team_id, entitlements_data,
                   info_plist_data, cert_pem, key_pem, tmpdir):
    """Ky tung slice cua FAT, rap lai FAT moi (offset can theo align)."""
    archs = _parse_fat(data)
    n = len(archs)
    signed = []
    for a in archs:
        sl = data[a["offset"]:a["offset"] + a["size"]]
        signed.append(sign_macho_bytes(sl, identifier, team_id,
                                       entitlements_data, info_plist_data,
                                       cert_pem, key_pem, tmpdir))
    header_len = 8 + 20 * n
    out = bytearray()
    out += struct.pack(">II", FAT_MAGIC, n)
    out += b"\x00" * (20 * n)
    for a, sl in zip(archs, signed):
        al = 1 << a["align"] if a["align"] < 31 else 1
        pos = _align_up(len(out), al)
        out += b"\x00" * (pos - len(out))
        off = len(out)
        out += sl
        struct.pack_into(">IIIII", out, a["entry_off"],
                         a["cputype"], a["subtype"], off, len(sl), a["align"])
    return bytes(out)


def is_fat(data):
    return _parse_fat(data) is not None


def sign_macho_file(path, identifier, team_id, entitlements_data,
                    info_plist_data, cert_pem, key_pem, tmpdir):
    """Ky 1 file Mach-O (64-bit hoac FAT), ghi de len file."""
    with open(path, "rb") as f:
        data = f.read()
    if is_fat(data):
        new = sign_fat_bytes(data, identifier, team_id, entitlements_data,
                             info_plist_data, cert_pem, key_pem, tmpdir)
    else:
        new = sign_macho_bytes(data, identifier, team_id, entitlements_data,
                               info_plist_data, cert_pem, key_pem, tmpdir)
    with open(path, "wb") as f:
        f.write(new)
    return new


# ---------------------------------------------------------------- Tu kiem tra

def _parse_superblob(data, sig_off):
    """Doc superblob o LC_CODE_SIGNATURE. Tra dict {type: bytes}."""
    dataoff, datasize = struct.unpack_from("<II", data, sig_off + 8)
    blob = data[dataoff:dataoff + datasize]
    if len(blob) < 12:
        raise SignBootError("Superblob qua ngan")
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise SignBootError("Superblob magic sai: 0x%08x" % magic)
    out = {}
    entries = [struct.unpack_from(">II", blob, 12 + i * 8) for i in range(count)]
    for typ, off in entries:
        if typ == 0x10000:
            # CMS la DER tran, khong co header: lay toi blob ke tiep / het
            ends = sorted([o for _t, o in entries] + [length])
            nxt = min([e for e in ends if e > off], default=length)
            out[typ] = blob[off:nxt]
        else:
            # Cac blob khac co header magic+length: dung length trong
            # header (khong lay ca byte dem can 8 sau blob).
            blen = struct.unpack_from(">I", blob, off + 4)[0]
            out[typ] = blob[off:off + blen]
    return out


def verify_macho_bytes(data, entitlements_data, info_plist_data,
                       cert_pem=None, tmpdir=None):
    """Kiem tra lai Mach-O da ky: hash page + slot dac biet + CMS
    (neu co cert_pem thi dung openssl cms -verify). Tra True neu dat."""
    if is_fat(data):
        for a in _parse_fat(data):
            sl = data[a["offset"]:a["offset"] + a["size"]]
            verify_macho_bytes(sl, entitlements_data, info_plist_data,
                               cert_pem, tmpdir)
        return True
    cmds = _walk_commands(data)
    sig = _find_cmd(cmds, LC_CODE_SIGNATURE)
    if sig is None:
        raise SignBootError("Khong tim thay LC_CODE_SIGNATURE sau khi ky")
    dataoff = struct.unpack_from("<I", data, sig["offset"] + 8)[0]
    blobs = _parse_superblob(data, sig["offset"])
    if 0 not in blobs:
        raise SignBootError("Superblob thieu CodeDirectory")
    cd = blobs[0]
    if len(cd) < _CD_HEADER_SIZE:
        raise SignBootError("CodeDirectory qua ngan")
    (magic, length, version, _flags, hash_off, ident_off,
     n_special, n_code, code_limit) = struct.unpack_from(">9I", cd, 0)
    if magic != CSMAGIC_CODEDIRECTORY:
        raise SignBootError("CodeDirectory magic sai")
    if code_limit != dataoff:
        raise SignBootError("CodeDirectory codeLimit (%d) != dataoff (%d)"
                            % (code_limit, dataoff))
    hash_size, hash_type = cd[36], cd[37]
    if hash_size != 32 or hash_type != 2:
        raise SignBootError("CodeDirectory khong dung SHA-256")
    # Slot dac biet (luu nguoc): hash[0] = slot n_special ... hash[n-1] = slot 1
    def _slot(n):
        idx = n_special - n
        return cd[hash_off + idx * 32: hash_off + (idx + 1) * 32]
    requirements = struct.pack(">III", CSMAGIC_REQUIREMENTS, 12, 0)
    want = {
        CSSLOT_INFOSLOT: _sha256(info_plist_data) if info_plist_data else b"\x00" * 32,
        2: _sha256(requirements),
        CSSLOT_ENTITLEMENTS: _sha256(entitlements_data) if entitlements_data else b"\x00" * 32,
    }
    for n, w in want.items():
        if n > n_special:
            continue
        if _slot(n) != w:
            raise SignBootError("Hash slot dac biet %d khong khop" % n)
    # Hash tung page (page cuoi chi toi codeLimit, giong luc build)
    for i in range(n_code):
        got = cd[hash_off + (n_special + i) * 32:
                 hash_off + (n_special + i + 1) * 32]
        end = min((i + 1) * PAGE_SIZE, code_limit)
        want_h = _sha256(data[i * PAGE_SIZE:end])
        if got != want_h:
            raise SignBootError("Hash page %d khong khop" % i)
    # CMS: neu co cert thi verify bang openssl
    if cert_pem and 0x10000 in blobs and tmpdir:
        cd_path = os.path.join(tmpdir, "verify_cd.bin")
        cms_path = os.path.join(tmpdir, "verify_cms.der")
        with open(cd_path, "wb") as f:
            f.write(cd)
        with open(cms_path, "wb") as f:
            f.write(blobs[0x10000])
        r = subprocess.run(
            ["openssl", "cms", "-verify", "-noverify", "-binary",
             "-inform", "DER",
             "-in", cms_path, "-content", cd_path, "-out", os.devnull],
            capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise SignBootError("openssl cms -verify loi: %s"
                                % (r.stderr or r.stdout)[:300])
    return True


def verify_macho_file(path, entitlements_data, info_plist_data,
                      cert_pem=None, tmpdir=None):
    with open(path, "rb") as f:
        data = f.read()
    return verify_macho_bytes(data, entitlements_data, info_plist_data,
                              cert_pem, tmpdir)


# ---------------------------------------------------------------- Ky ca IPA

def _bundle_info(app_dir):
    """Doc Info.plist cua .app -> (ten file thuc thi, bundle ID)."""
    info_path = os.path.join(app_dir, "Info.plist")
    with open(info_path, "rb") as f:
        info = plistlib.load(f)
    return info.get("CFBundleExecutable"), info.get("CFBundleIdentifier")


def _find_macho_files(app_dir):
    """Tim tat ca file Mach-O trong .app (chinh + Frameworks + PlugIns
    + .dylib), sap xep trong ra ngoai (sau nhat ky truoc)."""
    found = []
    for root, _dirs, files in os.walk(app_dir):
        for name in files:
            p = os.path.join(root, name)
            try:
                with open(p, "rb") as f:
                    head = f.read(4)
            except OSError:
                continue
            if head in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
                found.append(p)
    found.sort(key=lambda p: p.count(os.sep), reverse=True)
    return found


def _component_info_plist(macho_path, app_dir):
    """Info.plist cua bundle chua file Mach-O (framework/appex) hoac
    cua app chinh. Tra bytes (b'' neu khong co)."""
    d = os.path.dirname(macho_path)
    while True:
        cand = os.path.join(d, "Info.plist")
        if os.path.exists(cand):
            with open(cand, "rb") as f:
                return f.read()
        if os.path.abspath(d) == os.path.abspath(app_dir):
            return b""
        parent = os.path.dirname(d)
        if parent == d:
            return b""
        d = parent


def _component_bundle_id(macho_path, app_dir, main_bundle_id):
    """Bundle ID cua component: doc Info.plist cua no, neu khong co
    thi dung bundle ID app chinh + ten file."""
    d = os.path.dirname(macho_path)
    while True:
        cand = os.path.join(d, "Info.plist")
        if os.path.exists(cand):
            with open(cand, "rb") as f:
                info = plistlib.load(f)
            if info.get("CFBundleIdentifier"):
                return str(info["CFBundleIdentifier"])
        if os.path.abspath(d) == os.path.abspath(app_dir):
            break
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    base = os.path.splitext(os.path.basename(macho_path))[0]
    return "%s.%s" % (main_bundle_id, base)


def sign_ipa(unsigned_ipa, provision_path, cert_pem, key_pem, out_ipa, signer="auto"):
    """Ky IPA (tu chu, khong dung zsign). Tra duong dan IPA da ky."""
    if not os.path.exists(unsigned_ipa):
        raise SignBootError("Khong tim thay IPA: %s" % unsigned_ipa)
    if not os.path.exists(provision_path):
        raise SignBootError("Khong tim thay .mobileprovision: %s" % provision_path)
    if not os.path.exists(cert_pem) or not os.path.exists(key_pem):
        raise SignBootError("Khong tim thay cert/key PEM de ky")
    work = os.path.join(os.path.dirname(out_ipa) or ".", "signboot-work")
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    with zipfile.ZipFile(unsigned_ipa) as z:
        z.extractall(work)
    payload = os.path.join(work, "Payload")
    apps = [d for d in os.listdir(payload) if d.endswith(".app")]
    if not apps:
        raise SignBootError("IPA khong co Payload/*.app")
    app_dir = os.path.join(payload, apps[0])
    with open(provision_path, "rb") as f:
        prov_data = f.read()
    ent = _parse_provision_entitlements(prov_data)
    team_id = _provision_team_id(prov_data)
    with open(os.path.join(app_dir, "embedded.mobileprovision"), "wb") as f:
        f.write(prov_data)
    ent_plist = plistlib.dumps(ent, fmt=plistlib.FMT_XML)
    # v8.1 — SUA LOI NANG: .xcent phai chua TRUC TIEP dict entitlements
    # ({"application-identifier": ..., ...}), KHONG boc them 1 lop
    # {"Entitlements": {...}} nhu code cu. iOS doc file nay de ap
    # quyen cho app: boc them lop thi app khong co quyen nao (kể cả
    # application-identifier) nen khong chay duoc / cai that bai.
    # Slot 5 trong CodeDirectory + blob Entitlements trong superblob
    # van hash dung ent_plist nay nen tu kiem tra khong doi.
    with open(os.path.join(app_dir, "archived-expanded-entitlements.xcent"), "wb") as f:
        f.write(ent_plist)
    _exe, main_bundle_id = _bundle_info(app_dir)
    if not main_bundle_id:
        raise SignBootError("Khong doc duoc CFBundleIdentifier trong Info.plist")
    with open(os.path.join(app_dir, "Info.plist"), "rb") as f:
        app_info_plist = f.read()
    machos = _find_macho_files(app_dir)
    if not machos:
        raise SignBootError("Khong tim thay file Mach-O nao trong .app")
    log("Tim thay %d file Mach-O, ky tu trong ra ngoai..." % len(machos))
    tmpdir = tempfile.mkdtemp(prefix="signboot-sign-")
    try:
        for mp in machos:
            bid = _component_bundle_id(mp, app_dir, main_bundle_id)
            info_data = _component_info_plist(mp, app_dir)
            if mp == os.path.join(app_dir, _exe or ""):
                info_data = app_info_plist
            log("  Ky %s (%s)..." % (os.path.relpath(mp, app_dir), bid))
            sign_macho_file(mp, bid, team_id, ent_plist, info_data,
                            cert_pem, key_pem, tmpdir)
            verify_macho_file(mp, ent_plist, info_data, cert_pem, tmpdir)
        ok("Da ky xong %d file Mach-O, tu kiem tra deu dat" % len(machos))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    # Dong goi lai IPA, giu quyen thuc thi cho file Mach-O
    if os.path.exists(out_ipa):
        os.remove(out_ipa)
    with zipfile.ZipFile(out_ipa, "w", zipfile.ZIP_DEFLATED) as z:
        for root, _dirs, files in os.walk(work):
            for name in files:
                p = os.path.join(root, name)
                arc = os.path.relpath(p, work)
                zi = zipfile.ZipInfo(arc)
                mode = 0o755 if os.access(p, os.X_OK) or arc.endswith(".app/" + (_exe or "")) else 0o644
                zi.external_attr = (mode & 0xFFFF) << 16
                zi.compress_type = zipfile.ZIP_DEFLATED
                with open(p, "rb") as f:
                    z.writestr(zi, f.read())
    shutil.rmtree(work, ignore_errors=True)
    ok("Da tao IPA da ky: %s" % out_ipa)
    return out_ipa


# ---------------------------------------------------------------- Tu test offline

def _make_test_macho64(slack=40):
    """Tao Mach-O 64-bit toi thieu de test (khong phai file that cua app).
    __TEXT co 1 section __text, __LINKEDIT rong, LC_SYMTAB rong.
    slack = khoang trong sau load commands (du -> chen LC tai cho,
    khong du -> dich file)."""
    code = b"\x55\x48\x89\xe5\xb8\x2a\x00\x00\x00\x5d\xc3" * 8
    ncmds = 3
    sizeofcmds = 152 + 72 + 24
    hdr_len = 32 + sizeofcmds
    text_off = (hdr_len + slack + 7) // 8 * 8
    linkedit_off = (text_off + len(code) + 7) // 8 * 8
    data = bytearray(linkedit_off)
    struct.pack_into("<8I", data, 0, MH_MAGIC_64, 0x0100000C, 0, 0x2,
                     ncmds, sizeofcmds, 0, 0)
    o = 32
    struct.pack_into("<II", data, o, LC_SEGMENT_64, 152)
    data[o + 8:o + 24] = b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    struct.pack_into("<QQQQIIII", data, o + 24, 0x100000000, text_off,
                     0, text_off, 0x7, 0x5, 1, 0)
    so = o + 72
    data[so:so + 16] = b"__text\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    data[so + 16:so + 32] = b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    struct.pack_into("<QQIIIIIIII", data, so + 32, 0x100000000, len(code),
                     text_off, 2, 0, 0, 0x80000400, 0, 0, 0)
    o = 32 + 152
    struct.pack_into("<II", data, o, LC_SEGMENT_64, 72)
    data[o + 8:o + 24] = b"__LINKEDIT\x00\x00\x00\x00\x00\x00"
    struct.pack_into("<QQQQIIII", data, o + 24,
                     0x100000000 + linkedit_off, 0, linkedit_off, 0,
                     0x7, 0x1, 0, 0)
    o = 32 + 152 + 72
    struct.pack_into("<IIIIII", data, o, LC_SYMTAB, 24, 0, 0, 0, 0)
    data[text_off:text_off + len(code)] = code
    return bytes(data)


def selftest_signer(tmpdir):
    """Tu test ky Mach-O offline: tao cert test + Mach-O test, ky,
    tu kiem tra, ca FAT va ky lai. Can openssl. Tra True neu dat."""
    cert = os.path.join(tmpdir, "test-cert.pem")
    key = os.path.join(tmpdir, "test-key.pem")
    r = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key,
         "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=signboot-test"],
        capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise SignBootError("Tu test ky: khong tao duoc cert test: %s"
                            % (r.stderr or r.stdout)[:200])
    ent = plistlib.dumps(
        {"application-identifier": "TEAMID1234.com.hoang.signdev"},
        fmt=plistlib.FMT_XML)
    # v8.1: entitlements_data la BARE dict (dung dang .xcent that),
    # khong boc {"Entitlements": ...} nhu truoc.
    info = plistlib.dumps(
        {"CFBundleIdentifier": "com.hoang.signdev",
         "CFBundleExecutable": "SignDev"}, fmt=plistlib.FMT_XML)
    for name, slack in (("slack", 40), ("shift", 0)):
        p = os.path.join(tmpdir, "test-%s" % name)
        with open(p, "wb") as f:
            f.write(_make_test_macho64(slack=slack))
        sign_macho_file(p, "com.hoang.signdev", "TEAMID1234", ent, info,
                        cert, key, tmpdir)
        verify_macho_file(p, ent, info, cert, tmpdir)
        # Ky lai (dung lai LC_CODE_SIGNATURE cu)
        sign_macho_file(p, "com.hoang.signdev", "TEAMID1234", ent, info,
                        cert, key, tmpdir)
        verify_macho_file(p, ent, info, cert, tmpdir)
    # FAT: 2 slice
    s1 = _make_test_macho64(slack=40)
    s2 = bytearray(_make_test_macho64(slack=0))
    struct.pack_into("<I", s2, 8, 2)
    out = bytearray(struct.pack(">II", FAT_MAGIC, 2) + b"\x00" * 40)
    entries = []
    for sl in (s1, bytes(s2)):
        pos = (len(out) + 4095) // 4096 * 4096
        out += b"\x00" * (pos - len(out))
        entries.append((pos, len(sl)))
        out += sl
    for i, (pos, ln) in enumerate(entries):
        struct.pack_into(">IIIII", out, 8 + i * 20,
                         0x0100000C, i, pos, ln, 12)
    p = os.path.join(tmpdir, "test-fat")
    with open(p, "wb") as f:
        f.write(bytes(out))
    sign_macho_file(p, "com.hoang.signdev", "TEAMID1234", ent, info,
                    cert, key, tmpdir)
    verify_macho_file(p, ent, info, cert, tmpdir)
    # v8.1 — CMS phai DETACHED (mac dinh cua `openssl cms -sign`):
    # verify KHONG kem -content phai LOI (khong co content de doi
    # chieu); co -content thi dat (da kiem tra o verify_macho_file
    # o tren). Chu y: -nodetach co nghia NGUOC LAI (nhung content
    # vao CMS) nen KHONG duoc them — da kiem chung bang cmsout.
    p = os.path.join(tmpdir, "test-detached")
    with open(p, "wb") as f:
        f.write(_make_test_macho64(slack=40))
    sign_macho_file(p, "com.hoang.signdev", "TEAMID1234", ent, info,
                    cert, key, tmpdir)
    with open(p, "rb") as f:
        data = f.read()
    cmds = _walk_commands(data)
    sig = _find_cmd(cmds, LC_CODE_SIGNATURE)
    blobs = _parse_superblob(data, sig["offset"])
    cms_path = os.path.join(tmpdir, "detach-cms.der")
    with open(cms_path, "wb") as f:
        f.write(blobs[0x10000])
    r = subprocess.run(["openssl", "cms", "-verify", "-noverify", "-binary",
                        "-inform", "DER", "-in", cms_path, "-out", os.devnull],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode != 0, \
        "CMS van chua content (khong detached) — thieu -nodetach"
    # v8.1 — entitlements_data la BARE dict (dung dang .xcent that),
    # khong boc them lop {"Entitlements": ...}.
    ent_dict = plistlib.loads(ent)
    assert ent_dict.get("application-identifier") == "TEAMID1234.com.hoang.signdev"
    assert "Entitlements" not in ent_dict, \
        ".xcent khong duoc boc them lop Entitlements"
    # v8.1 — FAT_CIGAM (little-endian) doc dung offset/size: magic
    # ghi dang BE (BE BA FE CA) de doc BE ra 0xBEBAFECA, cac truong
    # sau do ghi dang LE.
    le = bytearray(struct.pack(">I", FAT_CIGAM) + struct.pack("<I", 1)
                   + b"\x00" * 20)
    struct.pack_into("<IIIII", le, 8, 0x0100000C, 0, 48, 100, 12)
    _archs = _parse_fat(bytes(le))
    assert _archs and _archs[0]["offset"] == 48 and _archs[0]["size"] == 100, _archs
    assert _parse_fat(struct.pack(">II", FAT_MAGIC, 1) + b"\x00" * 20) is not None
    return True


# ---------------------------------------------------------------- Tu test (v12)

def _self_test():
    """Test offline: ky Mach-O test + FAT + ky lai + CMS detached
    (can openssl). Tra 0 neu dat."""
    import shutil as _shutil
    tmpdir = tempfile.mkdtemp(prefix="sb_signer_test_")
    try:
        assert selftest_signer(tmpdir) is True
        print("sb_signer self-test: Mach-O + FAT + ky lai + CMS "
              "detached OK")
        return 0
    finally:
        _shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(_self_test())
