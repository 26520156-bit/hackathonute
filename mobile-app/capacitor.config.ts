/**
 * TrustShield AI — Capacitor 6 Native Android (.apk/.aab) & iOS (.ipa) Configuration
 * Wraps the unified 1-link production Super-App (https://hackathonute.vercel.app)
 * with native Camera, Microphone, Display Capture, Deep Links & Status Bar integration.
 */
const config = {
  appId: "vn.trustshield.ai.app",
  appName: "TrustShield AI",
  webDir: "../apps/web-dashboard/public",
  bundledWebRuntime: false,
  server: {
    url: "https://hackathonute.vercel.app/?source=native_app",
    cleartext: false,
    allowNavigation: [
      "hackathonute.vercel.app",
      "trustpay-ai-tau.vercel.app",
      "services.terrascope.be",
      "titiler.terrascope.be",
      "wmts.terrascope.be",
      "esa-worldcover.s3.eu-central-1.amazonaws.com",
    ],
  },
  android: {
    allowMixedContent: false,
    captureInput: true,
    webContentsDebuggingEnabled: false,
    backgroundColor: "#FAFAF8",
    permissions: [
      "android.permission.INTERNET",
      "android.permission.CAMERA",
      "android.permission.RECORD_AUDIO",
      "android.permission.MODIFY_AUDIO_SETTINGS",
      "android.permission.POST_NOTIFICATIONS",
      "android.permission.VIBRATE",
      "android.permission.FOREGROUND_SERVICE",
      "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    ],
    intentFilters: [
      {
        action: "VIEW",
        autoVerify: true,
        categories: ["DEFAULT", "BROWSABLE"],
        data: [
          { scheme: "https", host: "hackathonute.vercel.app", pathPrefix: "/" },
          { scheme: "trustshield", host: "open" },
        ],
      },
    ],
  },
  ios: {
    contentInset: "automatic",
    preferredContentMode: "mobile",
    allowsLinkPreview: false,
    scrollEnabled: true,
    backgroundColor: "#FAFAF8",
    infoPlist: {
      NSCameraUsageDescription:
        "TrustShield AI cần quyền Camera trước để quét xác thực khuôn mặt kèm Liveness người thật (0% lưu ảnh mặt thô).",
      NSMicrophoneUsageDescription:
        "TrustShield AI cần quyền Micro để cảnh báo cuộc gọi giả danh lừa đảo theo thời gian thực khi bạn chủ động bật ghi âm.",
      NSPhotoLibraryUsageDescription:
        "TrustShield AI cần quyền chọn ảnh biên lai chuyển khoản để kiểm tra dấu hiệu cắt ghép Photoshop/ELA.",
      UIRequiresFullScreen: false,
      UIStatusBarStyle: "UIStatusBarStyleDefault",
    },
    associatedDomains: ["applinks:hackathonute.vercel.app"],
  },
  plugins: {
    SplashScreen: {
      launchShowDuration: 1200,
      backgroundColor: "#0F172A",
      androidScaleType: "CENTER_INSIDE",
      showSpinner: false,
    },
    StatusBar: {
      style: "DARK",
      backgroundColor: "#0F172A",
      overlaysWebView: false,
    },
    Keyboard: {
      resize: "body",
      resizeOnFullScreen: true,
    },
    LocalNotifications: {
      smallIcon: "ic_stat_trustshield",
      iconColor: "#1E4F8F",
    },
  },
};

export default config;
