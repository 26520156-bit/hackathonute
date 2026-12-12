# Hướng Dẫn Đóng Gói TrustShield AI Thành Ứng Dụng Native Android (`.apk` / `.aab`) & iOS (`.ipa`)

Thư mục `mobile-app/` cho phép đóng gói trực tiếp Super-App `https://hackathonute.vercel.app/` thành bộ cài đặt gốc cho Google Play Store (Android TWA / Capacitor APK) và Apple App Store (iOS IPA) mà không cần viết lại giao diện.

---

## Cách 1 — Cài Đặt Tức Thì Không Cần Store (PWA 1 Chạm — Khuyên Dùng Demo)
- **Android (Chrome / Edge / Samsung Internet):** Mở `https://hackathonute.vercel.app` → Bấm nút **Tải App** trên thanh tiêu đề → Chọn **Cài App Android Ngay (1 Chạm)**.
- **iPhone / iPad (Safari):** Mở `https://hackathonute.vercel.app` bằng Safari → Bấm nút **Chia sẻ (`□↑`)** → Chọn **Thêm vào MH chính (Add to Home Screen)** → **Thêm**.

---

## Cách 2 — Build File Android `.apk` / `.aab` Siêu Nhẹ Bằng Bubblewrap TWA (3 Lệnh)
Yêu cầu: Node.js 20+, JDK 17+, Android SDK.

```powershell
cd mobile-app
npx.cmd @bubblewrap/cli update
npx.cmd @bubblewrap/cli build
```

- Kết quả: sinh file `app-release-signed.apk` (cài trực tiếp trên Android) và `app-release-bundle.aab` (tải lên Google Play Console).
- Lấy vân tay SHA-256 của keystore (`keytool -list -v -keystore android.keystore`) và cập nhật vào `apps/web-dashboard/public/.well-known/assetlinks.json` để ẩn hoàn toàn thanh địa chỉ Chrome khi mở app.

---

## Cách 3 — Build Native Android `.apk` & iOS `.ipa` Bằng Capacitor 6 (3 Lệnh)
Yêu cầu: Android Studio (cho `.apk`) hoặc macOS + Xcode 15+ (cho `.ipa`).

```powershell
cd mobile-app
npm.cmd install
npx.cmd cap add android; npx.cmd cap add ios; npx.cmd cap sync
```

- **Xuất Android `.apk`:** Mở `npx.cmd cap open android` (hoặc chạy `cd android; .\gradlew.bat assembleRelease`) → file `.apk` nằm tại `android/app/build/outputs/apk/release/`.
- **Xuất iOS `.ipa` (trên macOS):** Chạy `npx.cmd cap open ios` → Chọn Team Signing trong Xcode → **Product → Archive → Distribute App**.
- Toàn bộ quyền Camera (Quét khuôn mặt + Liveness), Micro (Cảnh báo cuộc gọi lừa đảo), Thông báo (`POST_NOTIFICATIONS` / `LocalNotifications`), Display Capture (Screen Guardian), iOS safe-area + bàn phím (`Keyboard: resize "body"`), và Deep Links (`trustshield://open`) đã được khai báo đồng bộ cho `https://hackathonute.vercel.app` trong `capacitor.config.ts` và `twa-manifest.json`.
