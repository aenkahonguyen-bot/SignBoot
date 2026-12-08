# signboot.py — SignBoot v12: cai SignDev (com.hoang.signdev) lan dau
# len iPhone bang Apple ID cua chinh ban, khong can may tinh.
#
#   python3 signboot.py                  (mac dinh: giao dien web)
#   python3 signboot.py --cli            (luong terminal, debug)
#   python3 signboot.py --check          (chi kiem tra dieu kien)
#   python3 signboot.py --selftest       (tu test phan lam duoc offline)
#   python3 signboot.py --diag           (chan doan vs mock iPhone)
#   python3 signboot.py --ipa <duong-dan-IPA>
#   python3 signboot.py --debug | --help
#
# Can: iOS 27+, Wi-Fi, LocalDevVPN da Connect, a-Shell/a-Shell mini,
# Apple ID PHU. Mat khau chi gui cho Apple, khong ghi log.

import getpass
import importlib
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from signboot.sb_common import (RPPAIRING_HOST, STATE, TARGET_APP_NAME,
                                    TARGET_BUNDLE_ID, VERSION, FlowCancelled,
                                    SignBootError, clear_resume, home_dir,
                                    load_resume)
except ImportError:
    from sb_common import (RPPAIRING_HOST, STATE, TARGET_APP_NAME,
                           TARGET_BUNDLE_ID, VERSION, FlowCancelled,
                           SignBootError, clear_resume, home_dir,
                           load_resume)

DEBUG = False
HOME = home_dir()


def _vlog(msg):
    if DEBUG:
        print("  [debug] %s" % msg, flush=True)


# ---------- nhap lieu terminal (EOF-safe) ----------
def ask(prompt, default=None, secret=False):
    suffix = (" [%s]" % default) if default else ""
    text = "%s%s: " % (prompt, suffix)
    try:
        if secret:
            v = getpass.getpass(text).strip()
        else:
            v = input(text).strip()
    except (EOFError, KeyboardInterrupt):
        print("  ! ask: khong doc duoc dong nhap (stdin EOF) — dung gia "
              "tri mac dinh")
        return default or ""
    return v or (default or "")


def _stdin_is_tty():
    try:
        return sys.stdin.isatty()
    except Exception:
        return False


def ask_yes(prompt, default=True):
    if not _stdin_is_tty():
        # stdin khong phai terminal (chay qua pipe): hoi cung chi
        # nhan EOF — tra gia tri mac dinh, khong bao gio crash.
        print("  ! ask_yes: stdin khong phai terminal — dung gia tri "
              "mac dinh (%s)" % ("Y" if default else "N"))
        return default
    d = "Y/n" if default else "y/N"
    try:
        v = input("%s [%s]: " % (prompt, d)).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("  ! ask_yes: stdin EOF — dung gia tri mac dinh (%s)"
              % ("Y" if default else "N"))
        return default
    if not v:
        return default
    return v in ("y", "yes", "co", "có")


# ---------- kiem tra LocalDevVPN (chi connect, KHONG gui du lieu) ----------
def _tcp_probe(host, port, timeout=3.0):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except Exception:
        return False
    try:
        s.close()
    except Exception:
        pass
    return True


def check_localdev_detail(host=RPPAIRING_HOST, rppairing_port=49152,
                          lockdown_port=62078):
    """(rp_open, lockdown_open): cong nao cua LocalDevVPN dang tra
    loi. Chi mo ket noi TCP roi dong ngay — KHONG gui bat ky byte
    nao (gui QueryType vao cong RPPairing bi reset)."""
    return (_tcp_probe(host, rppairing_port),
            _tcp_probe(host, lockdown_port))


def check_localdev(host=RPPAIRING_HOST, rppairing_port=49152,
                   lockdown_port=62078):
    """True neu noi duoc toi RPPairing (49152) hoac lockdownd (62078)
    qua LocalDevVPN. Chi mo ket noi TCP roi dong ngay — KHONG gui
    bat ky byte nao (gui QueryType vao cong RPPairing bi reset)."""
    rp_open, ld_open = check_localdev_detail(host, rppairing_port,
                                             lockdown_port)
    return rp_open or ld_open


def _localdev_warning(rp_open, ld_open):
    """Canh bao khi chi lockdownd (62078) tra loi ma RPPairing
    (49152) khong mo: VPN noi duoc nhung may chua mo cong
    Pair-Verify — kiem tra buoc 1 chi tra True/False chung chung
    nen loi nay bi giau (loi may that 12:16 08/12: buoc 1 qua,
    buoc 3 moi chet vi khong thay cong). Tra "" neu khong co gi
    can canh bao."""
    if not rp_open and ld_open:
        return ("LocalDevVPN nối được qua lockdownd (62078) nhưng cổng "
                "Pair-Verify (49152) chưa mở — bình thường trước khi "
                "Pair; sau khi ghép nối xong máy sẽ mở cổng này và "
                "luồng sẽ chờ tối đa 60 giây. Nếu sau đó vẫn không "
                "nối được: kiểm tra LocalDevVPN đang Connect + Chế độ "
                "nhà phát triển đang bật.")
    return ""


def _trigger_local_network_prompt(webui_port=None):
    """Kich hoat popup quyen Mang cuc bo truoc khi mo trang web."""
    try:
        from signboot.sb_mdns import send_local_network_trigger
    except ImportError:
        try:
            from sb_mdns import send_local_network_trigger
        except ImportError:
            send_local_network_trigger = None
    if send_local_network_trigger is None:
        return
    try:
        if send_local_network_trigger():
            print("Da gui yeu cau Mang cuc bo — thay popup thi bam "
                  "CHO PHEP.")
    except Exception as e:
        print("Khong gui duoc yeu cau Mang cuc bo (%s) — van chay "
              "tiep, kiem tra Cai dat > Mang cuc bo neu Pair that bai."
              % e)


def _wait(fn, attrs, timeout=900):
    """Lay gia tri tu wait_* cua STATE: ham co the tra truc tiep, hoac
    tra None va luu san vao cac thuoc tinh STATE (xem hop dong
    sb_common). Tra tuple neu co nhieu thuoc tinh, 1 gia tri neu co 1."""
    res = fn(timeout)
    if res is not None:
        return res
    vals = [getattr(STATE, a, "") for a in attrs]
    return tuple(vals) if len(vals) > 1 else vals[0]


def _set_step(n, title):
    STATE.set_step(n, title)
    STATE.add_log(title)
    print("\n=== [%d/7] %s ===" % (n, title), flush=True)


def _run_flow(ipa_path=None, check_only=False, web=False,
              pairing_server=None):
    """Chay 7 buoc. web=True -> moi cau nhap doi tren trang web,
    web=False -> hoi o terminal. pairing_server: Pair-Setup server da
    chay tu luc mo tool (quang ba truoc ca khi bam nut)."""
    try:
        # [1/7] Kiem tra LocalDevVPN — bao ro cong nao tra loi
        # (RPPairing 49152 / lockdownd 62078), khong dung chung 1
        # True/False: chi 62078 mo ma 49152 dong thi buoc 1 van
        # "qua" roi buoc 3 moi chet vi khong thay cong.
        _set_step(1, "Kiểm tra LocalDevVPN + mạng")
        rp_open, ld_open = check_localdev_detail()
        if not rp_open and not ld_open:
            print("Chua noi duoc iPhone qua LocalDevVPN (10.7.0.1:49152 "
                  "va :62078 deu dong).")
            if check_only:
                return 1
            if web:
                print("Web UI: doi ban chon 'Thu tiep' / 'Dung lai' "
                      "tren trang web...")
                if not _wait(STATE.wait_continue, ("continue_answer",)):
                    return 1
            else:
                return 2
        _warn = _localdev_warning(rp_open, ld_open)
        if _warn:
            print(_warn)
            STATE.add_log(_warn)
        if check_only:
            print("Kiem tra xong.")
            return 0

        # [2/7] Ghep noi — Pair-Setup chay ben trong rppairing_lockdown
        # khi chua co file pairing; Pair-Verify -> TLS -> CDTunnel
        # (buoc 3) cung chay ben trong do.
        _set_step(2, "Ghép nối iPhone (Pair-Setup)")
        from signboot.sb_rppairing import rppairing_lockdown
        from signboot.sb_rsd import lockdown_get_values
        # on_paired: web nhay sang buoc 3 NGAY khi da co pairing
        # (truoc khi tim cong + Pair-Verify) — v12.2 chi nhay buoc
        # sau khi ca _lockdown_once tra ve nen web dung im o
        # Pair-Setup trong luc tim cong.
        session = rppairing_lockdown(
            pairing_server,
            on_paired=lambda: _set_step(
                3, "Xác nhận lại + mở đường hầm "
                   "(Pair-Verify → TLS → CDTunnel)"))
        _vlog("phien RPPairing mo, UDID tam: %s"
              % getattr(session, "udid", ""))
        _set_step(3, "Xác nhận lại + mở đường hầm "
                     "(Pair-Verify → TLS → CDTunnel)")
        try:
            # [4/7] Lay UDID tu may
            _set_step(4, "Lấy UDID từ máy")
            udid = getattr(session, "udid", "") or ""
            info = {}
            if not udid:
                info = lockdown_get_values(session)
                udid = info.get("UniqueDeviceID", "") or ""
            if not udid:
                if web:
                    print("Web UI: doi ban nhap UDID tren trang web...")
                    udid = _wait(STATE.wait_udid, ("udid_value",))
                else:
                    udid = ask("Nhap UDID cua may (40 ky tu, lay tu "
                               "udid.tech hoac SideStore)")
            if len(udid) != 40:
                print("  ! UDID dai %d ky tu (chuan la 40) — Apple co "
                      "the tu choi" % len(udid))
            if info:
                STATE.device_info = dict(info)
            elif udid:
                STATE.device_info = {"UniqueDeviceID": udid}
            print("  ✓ UDID %s..." % str(udid)[:8])
        finally:
            session.close()

        # [5/7] Anisette + Dang nhap Apple ID + 2FA
        _set_step(5, "Đăng nhập Apple ID")
        from signboot.sb_anisette import get_headers
        from signboot.sb_gsa import Needs2FA, sign_in, verify_2fa
        anisette = get_headers()
        if web:
            print("Web UI: doi ban nhap Apple ID tren trang web...")
            email, password = _wait(STATE.wait_appleid,
                                    ("appleid_email", "appleid_pw"))
        else:
            email = ask("Email Apple ID (nen dung ID PHU)")
            password = ask("Mat khau Apple ID", secret=True)
        try:
            gsa_session = sign_in(email, password, anisette)
        except Needs2FA as need:
            if web:
                print("Web UI: Apple doi ma 2FA — doi ban nhap tren "
                      "trang web...")
                code = _wait(STATE.wait_2fa, ("twofa_code",))
            else:
                code = ask("Ma 2FA 6 so (gui ve thiet bi tin cay / SMS)")
            gsa_session = verify_2fa(
                code, email, password, anisette,
                session_id=getattr(need, "session_id", None),
                scnt=getattr(need, "scnt", None))
        password = None  # xoa khoi bo nho ngay sau khi dung xong
        if gsa_session.get("is_paid"):
            print("  ✓ Tai khoan tra phi — chung chi 1 nam, khong gioi "
                  "han 3 app")
        else:
            print("  ! Tai khoan mien phi — chung chi 7 ngay, toi da "
                  "3 app")

        # [6/7] Chung chi + profile
        _set_step(6, "Tạo chứng chỉ + profile")
        from signboot.sb_cert import (KEY_PATH, export_p12,
                                      make_key_and_csr, save_cert_der)
        from signboot.sb_portal import (create_profile, ensure_app_id,
                                        register_device,
                                        request_certificate)
        device_id = register_device(gsa_session, anisette, udid)
        _vlog("device_id: %s" % device_id)
        ensure_app_id(gsa_session, anisette, TARGET_BUNDLE_ID,
                      TARGET_APP_NAME)
        csr_pem = make_key_and_csr(email)
        cert_id, cert_der, _exp = request_certificate(
            gsa_session, anisette, csr_pem)
        _vlog("cert_id: %s" % cert_id)
        save_cert_der(cert_der)
        prov = create_profile(gsa_session, anisette, TARGET_BUNDLE_ID,
                              cert_id, device_id)
        prov_path = os.path.join(HOME, "signdev.mobileprovision")
        with open(prov_path, "wb") as f:
            f.write(prov)
        if web:
            print("Web UI: doi ban dat mat khau P12 tren trang web...")
            p12_pw = _wait(STATE.wait_p12, ("p12_pw",))
        else:
            p12_pw = ask("Dat mat khau cho file P12 (de SignDev dung "
                         "sau nay)", secret=True)
        export_p12(p12_pw)
        p12_pw = None
        print("  ✓ Da tao chung chi + profile + P12")

        # [7/7] Ky IPA SignDev + cai len may
        _set_step(7, "Ký + cài SignDev")
        if not ipa_path:
            if web:
                print("Web UI: doi ban nhap duong dan IPA tren trang "
                      "web...")
                ipa_path = _wait(STATE.wait_ipa, ("ipa_path",))
            else:
                ipa_path = ask("Duong dan file IPA %s CHUA KY (tu "
                               "GitHub Artifacts)" % TARGET_APP_NAME)
        out_ipa = os.path.join(HOME, "SignDev-signed.ipa")
        cert_pem = os.path.join(HOME, "signdev.cert.pem")
        from signboot.sb_signer import sign_ipa
        from signboot.sb_installer import install_signed_ipa
        sign_ipa(ipa_path, prov_path, cert_pem, KEY_PATH, out_ipa)
        print("  ✓ Da ky IPA: %s" % out_ipa)
        session = rppairing_lockdown(pairing_server)
        try:
            install_signed_ipa(session, out_ipa, TARGET_BUNDLE_ID)
        finally:
            session.close()
        STATE.set_done()
        clear_resume()
        print("\nXONG! Vao Cai dat > Cai dat chung > VPN & Quan ly "
              "thiet bi >")
        print("tin cay Apple ID %s, roi mo %s len dung."
              % (email, TARGET_APP_NAME))
        print("Sau nay %s tu gia han trong tab Apple ID, khong can "
              "signboot nua." % TARGET_APP_NAME)
        return 0
    except FlowCancelled:
        print("\nĐã dừng theo yêu cầu (hủy từ trang web hoặc gõ "
              "'quit').")
        return 130
    except SignBootError as e:
        STATE.set_error(str(e))
        print("\n✗ THAT BAI (khong gia vo thanh cong): %s" % e)
        print("Gui lai cho anh: anh chup man hinh doan log tren + buoc "
              "dang chay.")
        return 2
    except TimeoutError as e:
        STATE.set_error(str(e))
        info = STATE.save_resume_snapshot(str(e))
        print("\n✗ Het thoi gian cho nhap lieu: %s" % e)
        print("Trang thai da luu (resume.json) — file pairing KHONG "
              "mat. Chay lai signboot de tiep tuc tu buoc %d (%s), "
              "khong can ghep noi lai neu may da Pair."
              % (info["step"], info["step_title"]))
        return 2
    except KeyboardInterrupt:
        print("\nDa dung lai theo yeu cau.")
        return 130


def _self_test_file_lists():
    """install.sh phai tai DUNG moi file .py trong signboot/ tru
    sb_mockdevice.py (chi co trong repo de CI chay test). Lech danh
    sach la loi giong vu sb_cert.py bi sot o v12.1: chet o buoc 6 sau
    khi da ghep noi + dang nhap Apple ID xong. Cung kiem tra danh
    sach module cua selftest() bao het moi module."""
    import ast
    import glob
    import re
    base = os.path.dirname(os.path.abspath(__file__))
    actual = {os.path.basename(p)
              for p in glob.glob(os.path.join(base, "signboot", "*.py"))}
    ship = set(actual)
    ship.discard("sb_mockdevice.py")
    with open(os.path.join(base, "install.sh"), encoding="utf-8") as f:
        text = f.read()
    m = re.search(r"for f in ([^;]*); do", text, re.S)
    assert m, "khong tim thay danh sach tai trong install.sh"
    listed = set(m.group(1).replace("\\", " ").split())
    assert listed == ship, ("install.sh lech danh sach: thieu %s, thua %s"
                            % (sorted(ship - listed),
                               sorted(listed - ship)))
    with open(os.path.abspath(__file__), encoding="utf-8") as f:
        own = f.read()
    m2 = re.search(r"mods = (\[[^\]]*\])", own, re.S)
    assert m2, "khong tim thay danh sach mods trong selftest()"
    mods = set(ast.literal_eval(m2.group(1)))
    expect = {p[:-3] for p in actual if p.startswith("sb_")}
    assert mods == expect, ("selftest() lech danh sach module: thieu %s, "
                            "thua %s" % (sorted(expect - mods),
                                         sorted(mods - expect)))
    print("  ✓ danh sach file: install.sh khop signboot/*.py (%d file, "
          "tru mock) + selftest bao het %d module"
          % (len(ship), len(expect)))
    return 0


def _self_test_check_localdev():
    """Test offline check_localdev() voi listener TCP gia tren
    127.0.0.1: mo cong -> True, dong cong -> False, va server khong
    nhan duoc bat ky byte nao (connect-only)."""
    received = []

    def _dummy_server(port_holder):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port_holder.append(srv.getsockname()[1])
        srv.settimeout(5)
        try:
            conn, _addr = srv.accept()
            conn.settimeout(1)
            try:
                data = conn.recv(4096)
                if data:
                    received.append(data)
            except Exception:
                pass
            conn.close()
        except Exception:
            pass
        srv.close()

    import threading
    ports = []
    t = threading.Thread(target=_dummy_server, args=(ports,), daemon=True)
    t.start()
    for _ in range(50):
        if ports:
            break
        import time as _time
        _time.sleep(0.1)
    assert ports, "khong mo duoc listener gia de test check_localdev"
    assert check_localdev(host="127.0.0.1", rppairing_port=ports[0],
                          lockdown_port=59998), \
        "check_localdev phai True khi cong RPPairing mo"
    t.join(timeout=6)
    assert not received, \
        "check_localdev da gui du lieu (%r) — phai la connect-only, " \
        "khong gui QueryType" % (received,)
    assert not check_localdev(host="127.0.0.1", rppairing_port=59997,
                              lockdown_port=59998), \
        "check_localdev phai False khi ca 2 cong deu dong"
    print("  ✓ check_localdev: connect-only, khong gui du lieu")
    # v12.4: check_localdev_detail() bao ro cong nao mo — truong hop
    # chi 62078 mo ma 49152 dong phai hien canh bao cu the (may that
    # 12:16 08/12: buoc 1 qua, buoc 3 moi chet vi khong thay cong).
    import time as _time2

    def _listener():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(5)
        port = srv.getsockname()[1]

        def _accept_loop():
            end = _time2.monotonic() + 5
            while _time2.monotonic() < end:
                try:
                    conn, _a = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                try:
                    conn.close()
                except Exception:
                    pass
            srv.close()
        threading.Thread(target=_accept_loop, daemon=True).start()
        return port
    _rp = _listener()
    _ld = _listener()
    assert check_localdev_detail(host="127.0.0.1", rppairing_port=_rp,
                                 lockdown_port=_ld) == (True, True)
    assert check_localdev_detail(host="127.0.0.1", rppairing_port=59997,
                                 lockdown_port=_ld) == (False, True)
    assert check_localdev_detail(host="127.0.0.1", rppairing_port=_rp,
                                 lockdown_port=59998) == (True, False)
    assert check_localdev_detail(host="127.0.0.1", rppairing_port=59997,
                                 lockdown_port=59998) == (False, False)
    _w = _localdev_warning(False, True)
    assert "49152" in _w and "62078" in _w, _w
    assert _localdev_warning(True, True) == ""
    assert _localdev_warning(True, False) == ""
    assert _localdev_warning(False, False) == ""
    print("  ✓ check_localdev_detail: bao ro tung cong + canh bao "
          "62078-mo/49152-dong")
    return 0


def selftest():
    """Tu test offline: moi module sb_* (neu co _self_test) + mock
    full-chain + check_localdev connect-only. Tra 0 neu tat ca dat."""
    print("signboot --selftest (chi test phan offline duoc)")
    # CI (GitHub Actions) chay bang python he thong, chua co san
    # cryptography -> 6 module import loi va selftest exit 1. Tu cai
    # bang pip khi thieu; tren a-Shell cryptography da co san nen
    # khong chay toi day.
    try:
        import cryptography  # noqa: F401
    except ImportError:
        print("  ! chua co thu vien cryptography — dang cai bang pip...")
        try:
            import subprocess
            subprocess.run([sys.executable, "-m", "pip", "install",
                            "--quiet", "cryptography"],
                           check=True, timeout=300)
            import cryptography  # noqa: F401
            print("  ✓ da cai xong cryptography")
        except Exception as e:
            print("  ! khong cai duoc cryptography (%s) — cac module "
                  "can crypto se bao loi import" % e)
    mods = ["sb_common", "sb_webui", "sb_cert", "sb_mockdevice",
            "sb_pairsetup", "sb_rppairing", "sb_rsd", "sb_anisette",
            "sb_gsa", "sb_portal", "sb_crypto", "sb_signer",
            "sb_installer", "sb_mdns", "sb_cdtunnel", "sb_codec",
            "sb_srp", "sb_tlspsk"]
    failures = []
    for name in mods:
        try:
            mod = importlib.import_module("signboot." + name)
        except ImportError as e:
            print("  ✗ %s: khong import duoc (%s)" % (name, e))
            failures.append(name)
            continue
        fn = getattr(mod, "_self_test", None)
        if fn is None:
            print("  - %s: khong co _self_test, bo qua" % name)
            continue
        try:
            rc = fn()
        except Exception as e:
            print("  ✗ %s._self_test LOI: %s: %s"
                  % (name, type(e).__name__, e))
            failures.append(name)
            continue
        if rc not in (0, None):
            print("  ✗ %s._self_test tra %s" % (name, rc))
            failures.append(name)
        else:
            print("  ✓ %s OK" % name)
    try:
        from signboot.sb_mockdevice import run_full_chain
        assert run_full_chain() is True
        print("  ✓ mock full-chain OK")
    except ImportError as e:
        print("  ✗ mock full-chain: khong import duoc (%s)" % e)
        failures.append("mock-full-chain")
    except Exception as e:
        print("  ✗ mock full-chain LOI: %s: %s" % (type(e).__name__, e))
        failures.append("mock-full-chain")
    try:
        assert _self_test_check_localdev() == 0
    except Exception as e:
        print("  ✗ check_localdev LOI: %s: %s" % (type(e).__name__, e))
        failures.append("check_localdev")
    try:
        assert _self_test_file_lists() == 0
    except Exception as e:
        print("  ✗ danh sach file LOI: %s: %s" % (type(e).__name__, e))
        failures.append("file-lists")
    if failures:
        print("Tu test LOI: %s" % ", ".join(failures))
        return 1
    print("Tu test xong: cac phan offline OK.")
    print("Pairing/Anisette/GSA/portal + ky/cai tren iPhone that van "
          "CHUA test.")
    return 0


def main():
    global DEBUG
    args = sys.argv[1:]
    if "--debug" in args or os.environ.get("SIGNBOOT_DEBUG") == "1":
        DEBUG = True
        print("signboot: che do --debug BAT — in them log chi tiet")
    if "--help" in args or "-h" in args:
        print("signboot %s — cai %s (%s) lan dau, bang Apple ID cua "
              "chinh ban." % (VERSION, TARGET_APP_NAME, TARGET_BUNDLE_ID))
        print("Dung: python3 signboot.py [--cli | --check | --selftest | "
              "--diag | --ipa <duong-dan-IPA>]")
        print("Mac dinh: mo giao dien web tieng Viet o "
              "http://127.0.0.1:18080/<key>/ (key in ra o terminal)")
        print("  --cli: chay luong terminal cu (go lenh trong a-Shell, "
              "debug).")
        print("  --check: chi kiem tra LocalDevVPN + mang, khong ghep "
              "noi.")
        print("  --selftest: tu test phan lam duoc offline.")
        print("  --diag: chan doan vs mock iPhone (khong can may that).")
        print("  --debug: in them log chi tiet.")
        print("Can: iOS 27+, Wi-Fi, LocalDevVPN da Connect, a-Shell, "
              "Apple ID PHU.")
        return 0
    if "--selftest" in args:
        return selftest()
    if "--diag" in args:
        try:
            from signboot.sb_mockdevice import run_diag
        except ImportError:
            print("Chan doan (mock) chi co trong repo — goi cai tren "
                  "may nay khong co sb_mockdevice.py.")
            return 2
        passed, total = run_diag()
        return 0 if passed == total else 1

    print("signboot %s — cai %s lan dau (chi 1 app nay, khong cai app "
          "khac)" % (VERSION, TARGET_APP_NAME))
    print("CANH BAO: hay dung Apple ID PHU, khong dung Apple ID chinh.")
    print("Can: a-Shell duoc cap quyen Local Network (Cai dat > Quyen "
          "rieng tu & Bao mat > Mang cuc bo > bat a-Shell) + "
          "LocalDevVPN da Connect.")
    print("Trang web se xin quyen Mang cuc bo luc mo len — thay popup "
          "'Cho phep a-Shell...' thi bam CHO PHEP, roi bam 'Bat dau "
          "ghep noi' tren trang.")
    print("Mat khau chi gui cho Apple, khong ghi log, khong gui cho "
          "server nao khac.")
    ipa_path = None
    if "--ipa" in args:
        try:
            ipa_path = args[args.index("--ipa") + 1]
        except IndexError:
            print("--ipa can kem duong dan file IPA.")
            return 2
    check_only = "--check" in args

    # Held ticker: iOS dung app thi bao ngay (duong ham/phien co the
    # da dut) thay vi treo im — nhu siboot held.py.
    try:
        from signboot.sb_common import HeldTicker
    except ImportError:
        from sb_common import HeldTicker
    _held = HeldTicker(
        on_hold=lambda c, s, at: STATE.note_held(c, s, at))
    _held.start()
    # Lan truoc dung giua chung thi bao tiep tuc tu dau (pairing
    # van con, khong mat).
    _resume = load_resume()
    if _resume:
        print("Lan truoc dung o buoc %d (%s) — %s"
              % (_resume.get("step"), _resume.get("step_title"),
                 _resume.get("reason") or ""))
        print("File pairing van con — chay tiep, khong can ghep noi "
              "lai neu may da Pair.")

    if "--cli" in args:
        _trigger_local_network_prompt()
        print("Neu thay popup 'Cho phep a-Shell tim cac thiet bi tren "
              "mang cuc bo?' thi bam CHO PHEP. Neu khong thay: Cai dat > "
              "Quyen rieng tu & Bao mat > Mang cuc bo > bat a-Shell.")
        if _stdin_is_tty() and not ask_yes(
                "Da bam CHO PHEP o popup (hoac da bat a-Shell trong "
                "Cai dat > Mang cuc bo)?", default=True):
            print("Bat quyen Mang cuc bo cho a-Shell roi chay lai.")
            return 1
        return _run_flow(ipa_path, check_only, web=False)

    # Mac dinh: giao dien web — server chay o thread rieng, luong
    # 7 buoc chay o thread chinh, moi cau nhap doi tren trang web.
    try:
        from signboot.sb_webui import (AlreadyRunning, auto_open_url,
                                       start_webui)
    except ImportError as e:
        print("Web UI khong tai duoc (%s) — chay luong terminal thay "
              "the." % e)
        return _run_flow(ipa_path, check_only, web=False)
    try:
        _server, _port, _url = start_webui()
    except AlreadyRunning as e:
        print("\nDA CO 1 ban SignBoot dang chay: %s" % e)
        print("Mo tab web do ra dung tiep. Muon chay lai tu dau: tat tab")
        print("a-Shell cu truoc, roi chay lai: python3 signboot.py")
        return 1
    except Exception as e:
        print("Web UI khong mo duoc (%s: %s) — chay luong terminal "
              "thay the." % (type(e).__name__, e))
        return _run_flow(ipa_path, check_only, web=False)
    STATE.set_step(0, "Đang chuẩn bị…")
    # Quang ba Pair-Setup NGAY TU LUC MO TOOL (truoc ca khi bam nut):
    # dien thoai thay muc Pair trong Cai dat ngay ca khi user mo Cai
    # dat truoc roi moi bam nut tren web. Nut chi de mo PiP + xac
    # nhan quyen Mang cuc bo, khong phai de bat dau quang ba.
    pairing_server = None
    try:
        from signboot.sb_pairsetup import start_pair_setup
        try:
            from signboot.sb_rppairing import has_saved_pairing
        except ImportError:
            from sb_rppairing import has_saved_pairing
        if has_saved_pairing():
            # Da co pairing: KHONG quang ba identity Pair-Setup moi
            # — khong thi may lai hien muc Pair moi, user bam vao
            # nhap PIN cho mot luot ghep noi ma luong chinh khong
            # can; luong chinh that bai va thoat giua chung thi
            # dien thoai ket o man hinh nhap PIN (may that 12:19
            # 08/12). Luong se di thang toi cho cong + Pair-Verify.
            print("Da co file pairing — khong quang ba Pair-Setup "
                  "moi, chay thang toi xac nhan lai.")
        else:
            pairing_server = start_pair_setup(STATE)
            print("Dang quang ba de Pair — mo Cai dat > Che do nha "
                  "phat trien de thay muc Pair.")
    except Exception as e:
        print("Chua quang ba duoc luc mo tool (%s: %s) — se thu lai o "
              "buoc ghep noi." % (type(e).__name__, e))
    _trigger_local_network_prompt(_port)
    opened = auto_open_url(_url)
    print("Giao dien web: %s" % _url)
    if opened:
        print("Trang web da tu mo (%s) — lam theo huong dan tren "
              "trang." % opened)
    else:
        print("Khong tu mo duoc trang web — mo bang tay: %s" % _url)
        print("  (trong a-Shell: internalbrowser %s)" % _url)
    try:
        STATE.wait_permission(timeout=300)
        print("  ✓ Da cho phep Mang cuc bo — bat dau ghep noi")
    except FlowCancelled:
        print("  ! Da huy luc cho quyen Mang cuc bo.")
        return 130
    except TimeoutError as e:
        # KHONG tu chay tiep khi het gio cho quyen: chua xac nhan
        # thi Pair-Setup co the khong bao gio thay may.
        STATE.save_resume_snapshot(str(e))
        print("  ! Het 300 giay cho nut 'Bat dau ghep noi' — DUNG LAI, "
              "khong tu chay tiep.")
        print("  Bam 'Bat dau ghep noi' tren trang web roi chay lai; "
              "neu iOS khong hoi lai (da bam TU CHOI truoc day) thi "
              "bat tay: Cai dat > Mang cuc bo > a-Shell.")
        return 1
    # Luong 7 buoc chay o thread nen (daemon), main thread phuc vu
    # vong doc stdin: go 'quit' de huy, 'log' de xem log — khong con
    # kẹt o main thread khong huy duoc.
    _flow_result = {}

    def _flow_main():
        try:
            _flow_result["rc"] = _run_flow(
                ipa_path, check_only, web=True,
                pairing_server=pairing_server)
        except Exception as e:
            print("\n✗ LOI KHONG NGO: %s: %s" % (type(e).__name__, e))
            print("Gui lai cho anh: anh chup man hinh doan log tren + "
                  "buoc dang chay.")
            try:
                STATE.set_error("%s: %s" % (type(e).__name__, e))
            except Exception:
                pass
            _flow_result["rc"] = 2

    _flow_thread = threading.Thread(target=_flow_main, daemon=True)
    _flow_thread.start()
    print("Go 'quit' de dung, 'log' de xem log (trong cua so a-Shell).")
    # Doc stdin o thread rieng (hang doi): main chi poll 0.5 giay
    # 1 lan de biet luong xong — khong ket o readline khi luong da
    # xong ma user khong go gi.
    import queue as _queue
    _stdin_q = _queue.Queue()

    def _stdin_reader():
        while True:
            try:
                line = sys.stdin.readline()
            except (OSError, ValueError, KeyboardInterrupt):
                line = None
            _stdin_q.put(line)
            if not line:
                return

    threading.Thread(target=_stdin_reader, daemon=True).start()
    try:
        while _flow_thread.is_alive():
            try:
                line = _stdin_q.get(timeout=0.5)
            except _queue.Empty:
                continue
            if not line:
                break  # stdin EOF: cho luong chay xong
            cmd = line.strip().lower()
            if cmd in ("quit", "q", "thoat", "exit"):
                print("Dang huy luong...")
                STATE.request_cancel()
            elif cmd == "cancel":
                STATE.request_cancel()
            elif cmd == "log":
                for _l in list(STATE.logs[-20:]):
                    print(_l)
            elif cmd:
                print("Lenh khong biet: %s (go 'quit' de dung, 'log' "
                      "de xem log)" % cmd)
        _flow_thread.join()
        return _flow_result.get("rc", 2)
    finally:
        try:
            pairing_server.stop()
        except Exception:
            pass
        try:
            _server.shutdown()
            _server.server_close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
