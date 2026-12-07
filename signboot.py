#!/usr/bin/env python3
# signboot 7.2.0 — tool RIENG cua SignDev, chi de cai SignDev lan dau.
# Chay trong a-Shell / a-Shell mini bang python3 co san (native, co socket).
#   python3 signboot.py                (chay day du 7 buoc)
#   python3 signboot.py --check        (chi kiem tra dieu kien)
#   python3 signboot.py --selftest     (tu test phan lam duoc offline)
#   python3 signboot.py --help
# Can: thu vien `cryptography` cua a-Shell (3.4.8) + quyen Local Network
# cho a-Shell (Cai dat > Quyen rieng tu & Bao mat > Mang cuc bo).
#
# KHONG dung code/file cua bat ky du an nao khac. Chi dung lai cac giao thuc cong khai
# (usbmux/lockdownd, Anisette v3, GSA SRP-6a, portal v1, zsign).
# Mat khau Apple ID CHI gui cho Apple, KHONG ghi log, KHONG luu file
# (tru khi user chon luu, file quyen 0600). Hay dung Apple ID PHU.
# CHUA TEST end-to-end tren iPhone that — cac buoc chua xong se BAO LOI
# RO thay vi gia vo thanh cong. Xem README-HUONG-DAN.md.

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "signboot"))

from sb_common import (HOME, SIGNBOOT_VERSION, TARGET_APP_NAME, TARGET_BUNDLE_ID,
                       SignBootError, ask, ask_yes, fail, log, ok, step, stdin_is_tty, warn)
import sb_anisette
import sb_crypto
import sb_gsa
import sb_pairing
import sb_portal
import sb_signer
import sb_installer


def check_localdev():
    """Kiem tra co noi duoc lockdownd qua LocalDevVPN khong.
    Mo that 1 ket noi lockdownd (usbmuxd Connect, neu khong duoc thi noi
    thang 10.7.0.1:62078) roi gui QueryType, xong dong ngay — chi kiem
    tra, chua Pair. Loi thi in ro duong nao da thu."""
    try:
        sock = sb_pairing.connect_lockdown()
    except Exception as e:
        warn("Chua noi duoc lockdownd qua LocalDevVPN: %s" % e)
        print("  Kiem tra lai 3 thu nay roi chay lai:")
        print("  1) LocalDevVPN: mo app, bam Connect (phai hien da ket noi).")
        print("  2) Wi-Fi: dang bat Wi-Fi (khong dung 4G/5G).")
        print("  3) Quyen Mang cuc bo: Cai dat > Quyen rieng tu & Bao mat >")
        print("     Mang cuc bo > bat a-Shell.")
        return False
    try:
        resp = sb_pairing._lockdown_send_recv(
            sock, {"MessageType": "QueryType", "Label": "signboot"})
        ok("Noi duoc lockdownd qua LocalDevVPN (QueryType: %s)"
           % (resp.get("Type") or "khong ro"))
        return True
    except Exception as e:
        warn("Noi duoc socket nhung lockdownd khong tra loi QueryType: %s" % e)
        return False
    finally:
        try:
            sock.close()
        except Exception:
            pass


def selftest():
    """Tu test cac phan lam duoc offline (khong can iPhone, khong can Apple)."""
    print("signboot --selftest (chi test phan offline duoc)")
    # 1) DER + RSA thuan Python + CSR
    from sb_crypto import build_csr_pure
    pem, key = build_csr_pure("test@signdev.local")
    assert pem.startswith("-----BEGIN CERTIFICATE REQUEST-----"), "CSR PEM sai"
    assert key["n"] > 0 and key["e"] == 65537
    print("  ✓ RSA-2048 + CSR (Python thuan) OK")
    # 2) SRP: tinh M1 voi du lieu gia — chi kiem tra khong crash + M1 dai 32 byte
    import hashlib
    a_bytes, m1, m2 = sb_gsa._srp_m1("test@icloud.com", "matkhau", b"\x01" * 16, (2).to_bytes(256, "big"))
    assert len(m1) == 32 and len(m2) == 32
    print("  ✓ SRP-6a M1/M2 (32 byte) OK")
    # 3) Anisette: tao machine_id + parse header gia
    mid = sb_anisette.machine_id()
    assert mid
    h = sb_anisette._headers_from_json({"X-Apple-I-MD": "QUJD", "X-Apple-I-MD-M": "eA=="})
    assert h["X-Apple-I-MD"] == "QUJD"
    print("  ✓ Anisette parse header OK")
    # 4) plist encode/decode (GSA/lockdownd)
    from sb_common import plist_decode, plist_encode
    obj = {"MessageType": "Pair", "ProtocolVersion": "2"}
    assert plist_decode(plist_encode(obj)) == obj
    print("  ✓ plist encode/decode OK")
    # 4b) v7.2: ask_yes/ask EOF-safe (loi v7.1: chay qua `curl | sh`
    # stdin la pipe nen input() gap EOF va crash).
    from sb_common import _self_test as _common_self_test
    assert _common_self_test() == 0
    print("  ✓ sb_common: ask_yes/ask tra default khi stdin EOF / khong phai tty OK")
    import sb_cryptolib, sb_mdns, sb_keepalive, sb_pairsetup, sb_rppairing
    assert sb_cryptolib._self_test() == 0
    print("  ✓ cryptography: Ed25519/X25519/ChaCha (vector RFC) OK")
    assert sb_mdns._self_test() == 0
    print("  ✓ mDNS unicast v7: goi tin + 7 TXT + authTag base64 OK")
    assert sb_keepalive._self_test() == 0
    print("  ✓ keepalive: PiP HTML + watchdog + burst OK")
    assert sb_pairsetup._self_test() == 0
    print("  ✓ Pair-Setup host: SRP + handshake + M1/M2 (socket ao) OK")
    assert sb_rppairing._self_test() == 0
    print("  ✓ RPPairing: X25519/HKDF/SRP/OPack OK")
    # 5) Ky Mach-O that (CodeDirectory + CMS + superblob) tren Mach-O test
    import tempfile
    tmpdir = tempfile.mkdtemp(prefix="signboot-selftest-")
    try:
        import sb_signer
        sb_signer.selftest_signer(tmpdir)
        print("  ✓ Ky Mach-O (slack/shift/FAT/ky lai) + tu kiem tra OK")
    except Exception as e:
        print("  ✗ Tu test ky Mach-O LOI: %s" % e)
        raise
    # 6) Cai dat qua AFC + InstallationProxy voi mock server
    try:
        import sb_installer
        sb_installer.selftest_installer(tmpdir)
        print("  ✓ Cai dat (AFC upload + InstallationProxy) voi mock server OK")
    except Exception as e:
        print("  ✗ Tu test cai dat LOI: %s" % e)
        raise
    finally:
        import shutil
        shutil.rmtree(tmpdir, ignore_errors=True)
    print("Tu test xong: cac phan offline OK (gom ky Mach-O that + cai dat mock).")
    print("Pairing/Anisette/GSA/portal + ky/cai tren iPhone that van CHUA test.")


def main():
    args = sys.argv[1:]
    if "--help" in args or "-h" in args:
        print("signboot %s — cai %s (%s) lan dau, bang Apple ID cua chinh ban." % (SIGNBOOT_VERSION, TARGET_APP_NAME, TARGET_BUNDLE_ID))
        print("Dung: python3 signboot.py [--check | --selftest | --ipa <duong-dan-IPA>]")
        print("Can: iOS 27+, Wi-Fi, LocalDevVPN da Connect, a-Shell/a-Shell mini, Apple ID PHU.")
        print("Va: a-Shell duoc cap quyen Local Network (Cai dat > Mang cuc bo).")
        return 0
    if "--selftest" in args:
        selftest()
        return 0

    print("signboot %s — cai %s lan dau (chi 1 app nay, khong cai app khac)" % (SIGNBOOT_VERSION, TARGET_APP_NAME))
    print("CANH BAO: hay dung Apple ID PHU, khong dung Apple ID chinh.")
    print("Can: a-Shell duoc cap quyen Local Network (Cai dat > Quyen rieng tu")
    print("& Bao mat > Mang cuc bo > bat a-Shell) + LocalDevVPN da Connect.")
    print("Mat khau chi gui cho Apple, khong ghi log, khong gui cho server nao khac.")
    ipa_path = None
    if "--ipa" in args:
        ipa_path = args[args.index("--ipa") + 1]

    try:
        # [1/7] Kiem tra LocalDevVPN
        step(1, 7, "Kiem tra LocalDevVPN + mang")
        if not check_localdev():
            if "--check" in args:
                return 1
            if not stdin_is_tty():
                # v7.2: stdin khong phai terminal (vi du chay qua pipe ma
                # khong gan lai /dev/tty) thi KHONG hoi "tiep tuc?".
                # Hoi cung chi nhan EOF. Dung sach, huong dan chay lai.
                print("\nChua noi duoc iPhone va khong hoi duoc ban (stdin khong")
                print("phai terminal). Bat LocalDevVPN > Connect roi chay lai")
                print("tu terminal a-Shell: python3 signboot.py")
                return 2
            if not ask_yes("Tiep tuc du khong noi duoc iPhone?", default=False):
                return 1
        if "--check" in args:
            print("Kiem tra xong.")
            return 0

        # [2/7] Ghep noi
        step(2, 7, "Ghep noi iPhone voi chinh no (Pair)")
        udid, _record = sb_pairing.pair()
        if not udid:
            udid = ask("Nhap UDID cua may (40 ky tu, lay tu udid.tech hoac SideStore)")
        if len(udid) != 40:
            warn("UDID nhap vao dai %d ky tu (chuan la 40) — Apple co the tu choi" % len(udid))
        sock, session_id = sb_pairing.start_session()
        info = sb_pairing.query_device_info(sock, session_id)
        ok("May: %s • iOS %s • UDID %s..." % (info.get("DeviceName"), info.get("ProductVersion"), str(info.get("UniqueDeviceID"))[:8]))
        sock.close()

        # [3/7] Anisette
        step(3, 7, "Lay Anisette (dinh danh may cho Apple)")
        anisette = sb_anisette.get_headers()

        # [4/7] Dang nhap Apple ID + 2FA
        step(4, 7, "Dang nhap Apple ID (chi gui cho Apple)")
        email = ask("Email Apple ID (nen dung ID PHU)")
        password = ask("Mat khau Apple ID", secret=True)
        try:
            session = sb_gsa.sign_in(email, password, anisette)
        except sb_gsa.Needs2FA:
            code = ask("Ma 2FA 6 so (gui ve thiet bi tin cay / SMS)")
            session = sb_gsa.verify_2fa(code, email, password, anisette)
        if session["is_paid"]:
            ok("Tai khoan tra phi — chung chi 1 nam, khong gioi han 3 app")
        else:
            warn("Tai khoan mien phi — chung chi 7 ngay, toi da 3 app")

        # [5/7] Chung chi + profile cho com.hoang.signdev
        step(5, 7, "Tao chung chi + profile cho %s" % TARGET_BUNDLE_ID)
        device_id = sb_portal.register_device(session, anisette, udid)
        csr_pem = sb_crypto.make_key_and_csr(email)
        cert_id, cert_der, _exp = sb_portal.request_certificate(session, anisette, csr_pem)
        sb_crypto.save_cert_der(cert_der)
        prov = sb_portal.create_profile(session, anisette, TARGET_BUNDLE_ID, cert_id, device_id)
        with open(os.path.join(HOME, "signdev.mobileprovision"), "wb") as f:
            f.write(prov)
        p12_pw = ask("Dat mat khau cho file P12 (de SignDev dung sau nay)", secret=True)
        sb_crypto.export_p12(p12_pw)

        # [6/7] Ky IPA SignDev
        step(6, 7, "Ky IPA %s" % TARGET_APP_NAME)
        if not ipa_path:
            ipa_path = ask("Duong dan file IPA %s CHUA KY (tu GitHub Artifacts)" % TARGET_APP_NAME)
        out_ipa = os.path.join(HOME, "SignDev-signed.ipa")
        cert_pem = os.path.join(HOME, "signdev.cert.pem")
        sb_signer.sign_ipa(ipa_path, os.path.join(HOME, "signdev.mobileprovision"),
                           cert_pem, sb_crypto.KEY_PATH, out_ipa)

        # [7/7] Cai len may
        step(7, 7, "Cai %s len may" % TARGET_APP_NAME)
        sock, session_id = sb_pairing.start_session()
        try:
            sb_installer.install_signed_ipa(sock, session_id, out_ipa, TARGET_BUNDLE_ID)
        finally:
            sock.close()
        print("\nXONG! Vao Cai dat > Cai dat chung > VPN & Quan ly thiet bi >")
        print("tin cay Apple ID %s, roi mo %s len dung." % (email, TARGET_APP_NAME))
        print("Sau nay %s tu gia han trong tab Apple ID, khong can signboot nua." % TARGET_APP_NAME)
        return 0
    except SignBootError as e:
        print("\n✗ THAT BAI (khong gia vo thanh cong): %s" % e)
        print("Gui lai cho anh: anh chup man hinh doan log tren + buoc dang chay.")
        return 2
    except KeyboardInterrupt:
        print("\nDa dung lai theo yeu cau.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
