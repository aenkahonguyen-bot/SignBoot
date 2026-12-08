#!/bin/sh
# install.sh — signboot 11.4.0
# v11.0: KHONG tai sb_mockdevice.py (mock iPhone chi co trong repo, khong ship cho khach) — goi cai nho hon, khong co nut Chan doan (mock) tren web.
# v11.1 LUU Y: mock PHAI CO trong repo GitHub (cung phien ban voi host) vi workflow chay --selftest — chi khong SHIP trong goi cai, KHONG PHAI khong day len git (loi CI v11.0: day thieu mock v11.0 nen repo chay mock v10.0 k=g1 voi host v11.0 k=g384).
# Chay trong a-Shell / a-Shell mini (iOS 27+):
#   curl -fsSL https://raw.githubusercontent.com/aenkahonguyen-bot/SignBoot/main/install.sh | sh
# Lam gi:
#   1) Tai signboot.py + thu muc signboot/ tu repo GitHub cua user.
#   2) Kiem tra SHA-256 cua file tai ve (neu co file .sha256 trong repo).
#   3) Dat vao ~/Documents/.signboot/, them lenh `signboot` de chay lai sau nay.
#   4) Kiem tra thu vien `cryptography` cua a-Shell (v7 bat buoc co).
#   5) Chay `python3 signboot.py` ngay.
# KHONG tai code/file cua bat ky du an nao khac, KHONG gui mat khau di dau.
# Neu tai ve that bai (mang chan raw.githubusercontent.com), thu doi
# REPO_RAW thanh https://cdn.jsdelivr.net/gh/aenkahonguyen-bot/SignBoot@main/
# Can truoc khi chay: a-Shell duoc cap quyen Local Network
# (Cai dat > Quyen rieng tu & Bao mat > Mang cuc bo > bat a-Shell).

set -e
REPO_RAW="${SIGNBOOT_RAW:-https://raw.githubusercontent.com/aenkahonguyen-bot/SignBoot/main}"
# v8.7: a-Shell KHONG cho ghi o goc container ($HOME) — thu muc cai dat
# LUON la ~/Documents/.signboot (neu co thu muc Documents; chi khi nao
# khong co Documents moi dung ~/.signboot). Khong thu-ghi-roi-doi nua,
# khong in dong "(~/.signboot khong ghi duoc, doi sang ...)" gay hieu
# lam — file van ve dung cho, chi la dong log thua.
if [ -d "$HOME/Documents" ]; then
  DEST="$HOME/Documents/.signboot"
else
  DEST="$HOME/.signboot"
fi
BIN="$DEST/bin"

echo "signboot 11.4.0 — cai dat (chi tai code Python cua SignDev)"
echo "Thu muc cai dat: $DEST"
mkdir -p "$DEST" "$BIN"

echo "-> Dang tai signboot.py ..."
curl -fsSL "$REPO_RAW/signboot.py" -o "$DEST/signboot.py"
mkdir -p "$DEST/signboot"
for f in __init__.py sb_common.py sb_anisette.py sb_gsa.py sb_portal.py sb_crypto.py sb_pairing.py sb_rppairing.py sb_rsd.py sb_opack.py sb_cryptolib.py sb_tlspsk.py sb_cdtunnel.py sb_siphash.py sb_mdns.py sb_pairsetup.py sb_keepalive.py sb_webui.py sb_signer.py sb_installer.py; do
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

# Wrapper `signboot`: chay lai sau nay TU terminal that, stdin luc do
# da la terminal nen KHONG ep /dev/tty o day — ep cung se lam hong
# cach goi khong tuong tac (vi du: echo y | signboot).
cat > "$BIN/signboot" <<EOF
#!/bin/sh
exec python3 "$DEST/signboot.py" "$@"
EOF
chmod +x "$BIN/signboot"

echo "-> Kiem tra cu phap Python ..."
python3 -m py_compile "$DEST/signboot.py" "$DEST/signboot/"*.py && echo "   Python OK"

echo "-> Kiem tra thu vien cryptography (v7 bat buoc) ..."
python3 -c "import cryptography; print('   cryptography', cryptography.__version__)" || {
  echo "   KHONG co thu vien cryptography trong a-Shell nay."
  echo "   Cai bang: pip install cryptography"
  echo "   Roi chay lai: python3 $DEST/signboot.py"
  exit 1
}

echo ""
echo "Da cai xong. Chay ngay:"
echo "  python3 $DEST/signboot.py"
echo "Sau nay chay lai chi can go: signboot"
echo "(Can LocalDevVPN da Connect + a-Shell duoc cap quyen Local Network truoc khi chay.)"
echo ""

# Chay ngay neu duoc goi qua pipe (curl | sh)
# v7.2 (sua loi v7.1, IMG_6078): khi chay qua pipe, stdin cua `sh` la
# pipe chu khong phai terminal, nen input() trong Python gap EOF ngay
# va crash o cau hoi "Tiep tuc du khong noi duoc iPhone?". Gan stdin
# ve /dev/tty de cac cau hoi y/N hoat dong binh thuong. Neu khong co
# /dev/tty thi chay binh thuong — ask_yes() cua v7.2 se tra gia tri
# mac dinh thay vi crash, va main() se dung sach o buoc [1/7].
if [ -r /dev/tty ]; then
  python3 "$DEST/signboot.py" "$@" < /dev/tty
else
  python3 "$DEST/signboot.py" "$@"
fi
