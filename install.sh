#!/bin/sh
# install.sh — signboot 6.2.0
# Chay trong a-Shell / a-Shell mini (iOS 27+):
#   curl -fsSL https://raw.githubusercontent.com/aenkahonguyen-bot/SignBoot/main/install.sh | sh
# Lam gi:
#   1) Tai signboot.py + thu muc signboot/ tu repo GitHub cua user.
#   2) Kiem tra SHA-256 cua file tai ve (neu co file .sha256 trong repo).
#   3) Dat vao ~/.signboot/, them lenh `signboot` de chay lai sau nay.
#   4) Chay `python3 signboot.py` ngay.
# KHONG tai code/file cua bat ky du an nao khac, KHONG gui mat khau di dau.
# Neu tai ve that bai (mang chan raw.githubusercontent.com), thu doi
# REPO_RAW thanh https://cdn.jsdelivr.net/gh/aenkahonguyen-bot/SignBoot@main/

set -e
REPO_RAW="${SIGNBOOT_RAW:-https://raw.githubusercontent.com/aenkahonguyen-bot/SignBoot/main}"
DEST="$HOME/.signboot"
# a-Shell: ~ la goc container, iOS khong cho tao thu muc o do.
# Thu ~/.signboot truoc, khong ghi duoc thi doi sang ~/Documents/.signboot.
if ! mkdir -p "$DEST" 2>/dev/null || ! touch "$DEST/.write-test" 2>/dev/null; then
  DEST="$HOME/Documents/.signboot"
  echo "   (~/.signboot khong ghi duoc, doi sang $DEST)"
fi
rm -f "$DEST/.write-test" 2>/dev/null || true
BIN="$DEST/bin"

echo "signboot 6.2.0 — cai dat (chi tai code Python cua SignDev)"
mkdir -p "$DEST" "$BIN"

echo "-> Dang tai signboot.py ..."
curl -fsSL "$REPO_RAW/signboot.py" -o "$DEST/signboot.py"
mkdir -p "$DEST/signboot"
for f in __init__.py sb_common.py sb_anisette.py sb_gsa.py sb_portal.py sb_crypto.py sb_pairing.py sb_rppairing.py sb_opack.py sb_chacha.py sb_tlspsk.py sb_cdtunnel.py sb_ed25519.py sb_siphash.py sb_mdns.py sb_pairsetup.py sb_signer.py sb_installer.py; do
  echo "-> Dang tai signboot/$f ..."
  curl -fsSL "$REPO_RAW/signboot/$f" -o "$DEST/signboot/$f"
done

if command -v sha256sum >/dev/null 2>&1; then
  echo "-> Kiem tra SHA-256 (neu repo co file SHA256SUMS) ..."
  curl -fsSL "$REPO_RAW/SHA256SUMS" -o "$DEST/SHA256SUMS" 2>/dev/null || echo "   (khong co SHA256SUMS trong repo, bo qua kiem tra — hay tu them file nay khi release)"
  if [ -f "$DEST/SHA256SUMS" ]; then
    (cd "$DEST" && sha256sum -c SHA256SUMS) || { echo "SHA-256 KHONG KHOP — dung chay tiep!"; exit 1; }
  fi
else
  echo "   (khong co sha256sum trong a-Shell, bo qua kiem tra SHA-256)"
fi

cat > "$BIN/signboot" <<EOF
#!/bin/sh
exec python3 "$DEST/signboot.py" "$@"
EOF
chmod +x "$BIN/signboot"

echo "-> Kiem tra cu phap Python ..."
python3 -m py_compile "$DEST/signboot.py" "$DEST/signboot/"*.py && echo "   Python OK"

echo ""
echo "Da cai xong. Chay ngay:"
echo "  python3 $DEST/signboot.py"
echo "Sau nay chay lai chi can go: signboot"
echo "(Can LocalDevVPN da Connect truoc khi chay.)"
echo ""

# Chay ngay neu duoc goi qua pipe (curl | sh)
python3 "$DEST/signboot.py" "$@"
