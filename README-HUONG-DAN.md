# SignBoot 12.0 — Hướng dẫn

## SignBoot là gì?

SignBoot là tool **riêng của SignDev**, chạy trên chính iPhone của bạn, để **cài
SignDev lần đầu** mà không cần máy tính, không cần siboot, zsign, ESign hay
SideStore. Tool tự ghép nối iPhone với chính nó qua LocalDevVPN, tạo chứng
chỉ miễn phí từ Apple ID của bạn, ký file IPA SignDev rồi cài thẳng lên máy.

## Cần gì trước khi chạy?

- iPhone chạy **iOS 27**, đã bật **Developer Mode** (Chế độ nhà phát triển)
  trong Cài đặt > Quyền riêng tư & Bảo mật, và đã khởi động lại máy.
- App **LocalDevVPN** đã cài, mở lên bấm **Connect** (hiện Connected).
- Đang dùng **Wi-Fi** (không dùng 4G/5G).
- a-Shell được cấp quyền **Local Network** (Cài đặt > Quyền riêng tư & Bảo mật
  > Mạng cục bộ > bật a-Shell).
- Một **Apple ID phụ** (không phải Apple ID chính) để tạo chứng chỉ miễn phí
  7 ngày — chứng chỉ miễn phí chỉ ký được tối đa 3 app.

## Cài đặt (1 dòng)

Mở a-Shell rồi dán:

```sh
curl -fsSL https://raw.githubusercontent.com/aenkahonguyen-bot/SignBoot/main/install.sh | sh
```

## Test lại từ đầu (máy sạch)

```sh
rm -rf ~/Documents/.signboot
curl -fsSL https://raw.githubusercontent.com/aenkahonguyen-bot/SignBoot/main/install.sh | sh
```

Rồi mở link trang web mà terminal in ra, bấm **Bắt đầu**.

## 7 bước chạy

1. Bật LocalDevVPN, mở trang web của tool, bấm **Bắt đầu ghép nối**.
2. Sang Cài đặt bấm **Pair**, nhập mật khẩu máy, rồi nhập mã PIN 6 số hiện trên PiP/trang web.
3. Tool lấy UDID của máy (nếu không lấy được thì nhập tay).
4. Nhập Apple ID phụ + mật khẩu (chỉ gửi cho Apple, không lưu lại).
5. Nhập mã 2FA nếu Apple hỏi.
6. Tool tự tạo chứng chỉ, ký file IPA SignDev.
7. Cài SignDev lên máy — xong, mở SignDev dùng như app thường.

## Lưu ý thật

- **Chưa test end-to-end trên iPhone thật** — Pair-Verify trở đi mới kiểm
  chứng bằng máy giả (mock). Ghép nối Pair-Setup đã chạy được trên máy thật.
- Chứng chỉ miễn phí hết hạn sau **7 ngày** — chạy lại tool để gia hạn.
- Nếu gặp lỗi, chụp **log terminal** gửi lại, đừng tự sửa gì thêm trước khi
  có log thật.
