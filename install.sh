#!/bin/sh
# install.sh — SignBoot 12.4.0
# Cai dat tren iPhone (a-Shell / a-Shell mini, iOS 27+):
#   curl -fsSL https://raw.githubusercontent.com/aenkahonguyen-bot/SignBoot/main/install.sh | sh
# Lam gi:
#   1) Tai signboot.py + thu muc signboot/ tu repo GitHub cua user
#      (thu raw.githubusercontent.com truoc, doi sang jsDelivr neu loi).
#   2) Kiem tra SHA-256 cua file tai ve (neu repo co SHA256SUMS).
#   3) Dat vao ~/Documents/.signboot/, them lenh `signboot` de chay lai.
#   4) Kiem tra thu vien `cryptography` cua a-Shell (bat buoc tu v7).
#   5) Chay `python3 signboot.py` ngay.
# KHONG tai code/file cua bat ky du an nao khac, KHONG gui mat khau di dau.
# Can truoc khi chay: LocalDevVPN da Connect + a-Shell duoc cap quyen
# Local Network (Cai dat > Quyen rieng tu & Bao mat > Mang cuc bo).

set -e

# Chay qua pipe (curl | sh): stdin luc nay la pipe chua script, khong
# phai terminal, nen cac cau hoi nhap lieu se gap EOF. Doc het phan con
# lai cua script vao file tam roi chay lai file do voi stdin la /dev/tty.
if [ -z "$SIGNBOOT_REEXEC" ] && [ ! -t 0 ] && [ -r /dev/tty ]; then
  _tmp="$(mktemp)"
  cat > "$_tmp"
  SIGNBOOT_REEXEC=1 exec sh "$_tmp" "$@" < /dev/tty
fi

REPO_RAW="${SIGNBOOT_RAW:-https://raw.githubusercontent.com/aenkahonguyen-bot/SignBoot/main}"
FALLBACK_RAW="https://cdn.jsdelivr.net/gh/aenkahonguyen-bot/SignBoot@main/"

if [ -d "$HOME/Documents" ]; then
  DEST="$HOME/Documents/.signboot"
else
  DEST="$HOME/.signboot"
fi

echo "SignBoot 12.4.0 — cai dat (chi tai code Python cua SignDev)"
echo "Thu muc cai dat: $DEST"
mkdir -p "$DEST/signboot"

command -v curl >/dev/null 2>&1 || {
  echo "Khong co lenh curl trong a-Shell — khong tai duoc file."
  exit 1
}

# Tai 1 file: thu REPO_RAW truoc, doi sang FALLBACK_RAW neu loi.
dl() {
  _rel="$1"
  _out="$2"
  if curl -fsSL "$REPO_RAW/$_rel" -o "$_out" 2>/dev/null; then
    return 0
  fi
  echo "   (tai tu raw that bai, thu lai qua jsDelivr...)"
  curl -fsSL "$FALLBACK_RAW$_rel" -o "$_out"
}

echo "-> Dang tai signboot.py ..."
dl "signboot.py" "$DEST/signboot.py"
for f in __init__.py sb_common.py sb_codec.py sb_crypto.py sb_srp.py \
         sb_mdns.py sb_pairsetup.py sb_rppairing.py sb_tlspsk.py \
         sb_cdtunnel.py sb_rsd.py sb_anisette.py sb_gsa.py sb_portal.py \
         sb_cert.py sb_signer.py sb_installer.py sb_webui.py; do
  echo "-> Dang tai signboot/$f ..."
  dl "signboot/$f" "$DEST/signboot/$f"
done
# Chu y: KHONG tai sb_mockdevice.py (mock iPhone chi co trong repo de CI
# chay test, khong ship cho may khach).

if command -v sha256sum >/dev/null 2>&1; then
  echo "-> Kiem tra SHA-256 (neu repo co file SHA256SUMS) ..."
  if curl -fsSL "$REPO_RAW/SHA256SUMS" -o "$DEST/SHA256SUMS" 2>/dev/null; then
    (cd "$DEST" && sha256sum -c SHA256SUMS) || {
      echo "SHA-256 KHONG KHOP — dung chay tiep!"
      exit 1
    }
  else
    echo "   (khong co SHA256SUMS trong repo, bo qua kiem tra)"
  fi
else
  echo "   (khong co sha256sum trong a-Shell, bo qua kiem tra SHA-256)"
fi

# Wrapper `signboot` de chay lai sau nay tu terminal that.
if [ -d "$HOME/Documents" ]; then
  WRAP_DIR="$HOME/Documents/bin"
else
  WRAP_DIR="$DEST/bin"
fi
if mkdir -p "$WRAP_DIR" 2>/dev/null && [ -w "$WRAP_DIR" ]; then
  cat > "$WRAP_DIR/signboot" <<EOF
#!/bin/sh
exec python3 "$DEST/signboot.py" "\$@"
EOF
  chmod +x "$WRAP_DIR/signboot"
  echo "Lenh chay lai: signboot (da them vao $WRAP_DIR)"
else
  echo "   (khong ghi duoc $WRAP_DIR, bo qua wrapper — chay bang python3 $DEST/signboot.py)"
fi

echo "-> Kiem tra cu phap Python ..."
python3 -m py_compile "$DEST/signboot.py" "$DEST/signboot/"*.py && echo "   Python OK"

echo "-> Kiem tra thu vien cryptography ..."
if ! python3 -c "import cryptography; print('   cryptography', cryptography.__version__)"; then
  echo "   KHONG co thu vien cryptography trong a-Shell nay."
  echo "   Cai bang: pip install cryptography"
  echo "   Roi chay lai: python3 $DEST/signboot.py"
  exit 1
fi

echo ""
echo "Da cai xong. Chay ngay:"
echo "  python3 $DEST/signboot.py"
echo "(Can LocalDevVPN da Connect + a-Shell duoc cap quyen Local Network truoc khi chay.)"
echo ""

# Chay ngay: neu co /dev/tty thi gan stdin ve do de cac cau hoi nhap
# lieu hoat dong (truong hop chay qua pipe); khong co thi chay thuong.
if [ -r /dev/tty ]; then
  python3 "$DEST/signboot.py" "$@" < /dev/tty
else
  python3 "$DEST/signboot.py" "$@"
fi
