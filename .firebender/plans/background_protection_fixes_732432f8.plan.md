<!--firebender-plan
name: Background Protection Fixes
overview: Fix the APK download detection (switch from unreliable FileObserver to DownloadManager broadcast) and implement proper pre-click URL interception via an Intent Filter activity that acts as a link scanner before opening any URL in a real browser.
todos:
  - id: download-receiver
    content: "Create DownloadCompleteReceiver.kt for DownloadManager.ACTION_DOWNLOAD_COMPLETE broadcast"
  - id: apk-utils-stream
    content: "Add calculateSha256FromStream() to ApkScannerUtils.kt"
  - id: apk-service-uri
    content: "Add scanApkFromUri() method to ApkDownloadObserverService.kt"
  - id: url-intercept-activity
    content: "Create UrlInterceptActivity.kt with auto-scan Compose UI and open-in-browser action"
  - id: manifest-updates
    content: "Update AndroidManifest.xml: register DownloadCompleteReceiver + UrlInterceptActivity with http/https intent filters"
  - id: accessibility-cleanup
    content: "Clean up CyberShieldAccessibilityService.kt: remove heuristic pre-filter, keep as passive background monitor"
-->

# Background Protection Fixes

## Current Problems

**APK monitoring fails on physical devices** because `FileObserver` on `/Downloads` requires `MANAGE_EXTERNAL_STORAGE`, which must be manually enabled in Settings → Special App Access. On Android 11+ with scoped storage, this is unreliable across OEM ROMs (Nothing Phone included).

**URL scanning fires after the click** because the Accessibility Service reads URLs from screen text reactively — the user may have already tapped the link before the scan completes.

---

## Fix 1 — APK: Replace FileObserver with DownloadManager Broadcast

### How it works now
```
FileObserver → CLOSE_WRITE event → needs MANAGE_EXTERNAL_STORAGE → fails silently
```

### How it will work
```
User downloads APK in any browser
→ DownloadManager.ACTION_DOWNLOAD_COMPLETE broadcast fires
→ DownloadCompleteReceiver queries DownloadManager for the file URI
→ If .apk → passes URI to ApkDownloadObserverService scan pipeline
→ SHA-256 via ContentResolver.openInputStream() (no special storage permission needed)
→ hash sent to backend → verdict → notify/block
```

### Changes

- **New `DownloadCompleteReceiver.kt`** (`service/` package) — `BroadcastReceiver` for `DownloadManager.ACTION_DOWNLOAD_COMPLETE`. Queries `DownloadManager` for the download URI + local filename. If the file ends in `.apk`, dispatches to the service scan pipeline.

- **[`ApkDownloadObserverService.kt`](app/src/main/java/com/badruddin/fypcybershield/service/ApkDownloadObserverService.kt)** — Add a new `scanApkFromUri(uri: Uri, displayName: String)` method that reads the file via `contentResolver.openInputStream(uri)` for hashing (streaming SHA-256) instead of a file path. Keep the existing `FileObserver` path as a secondary monitor for sideloaded files from file managers.

- **[`ApkScannerUtils.kt`](app/src/main/java/com/badruddin/fypcybershield/utils/ApkScannerUtils.kt)** — Add `calculateSha256FromStream(inputStream: InputStream): String?` overload so hashing works on a content URI stream.

- **[`AndroidManifest.xml`](app/src/main/AndroidManifest.xml)** — Register `DownloadCompleteReceiver` for `android.intent.action.DOWNLOAD_COMPLETE` (exported, no permissions needed since it's a system broadcast).

---

## Fix 2 — URL: Pre-Click Interception via Intent Filter Activity

### How it works now
```
User sees link in WhatsApp → taps it → Accessibility Service reads text → 
scans URL → warning fires AFTER browser already opened the page
```

### How it will work
```
User taps any http/https link in any app
→ Android shows chooser: [Chrome] [CyberShield] [Firefox]
→ User selects CyberShield (once set as Always, it becomes automatic)
→ UrlInterceptActivity launches, URL extracted from intent.data
→ Auto-starts ML scan via UrlScannerViewModel
→ Shows verdict screen (SAFE / SUSPICIOUS / PHISHING)
→ If SAFE → "Open in Browser" button → opens Chrome/default browser
→ If PHISHING → red warning, "Go Back" or "Open Anyway (Unsafe)" 
```

```mermaid
flowchart TD
    A[User taps link in WhatsApp/SMS/Email] --> B[Android shows app chooser]
    B --> C[User selects CyberShield]
    C --> D[UrlInterceptActivity.onCreate gets intent.data URL]
    D --> E[Auto-call viewModel.scanUrl]
    E --> F{Backend ML verdict}
    F -->|SAFE| G["Green card + 'Open in Browser' button"]
    F -->|SUSPICIOUS| H["Amber warning + 'Open Anyway' + 'Cancel'"]
    F -->|PHISHING| I["Red block + 'Open Anyway Unsafe' + 'Go Back'"]
    G --> J[Intent.ACTION_VIEW to Chrome/default browser]
    H --> J
    I --> K[Activity finishes, URL blocked]
```

### Changes

- **New `UrlInterceptActivity.kt`** (`ui/screen/urlintercept/`) — A `ComponentActivity` that:
  - Extracts the URL from `intent.data` in `onCreate`
  - Hosts a Compose screen with the URL scanner verdict UI (reuses `UrlScannerViewModel`)
  - Auto-triggers the scan on launch without user needing to tap anything
  - Has three outcome states with appropriate colors/buttons
  - "Open in Browser" launches `Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE)` excluding `com.badruddin.fypcybershield` to avoid recursion

- **[`AndroidManifest.xml`](app/src/main/AndroidManifest.xml)** — Add to `UrlInterceptActivity`:
  ```xml
  <intent-filter>
      <action android:name="android.intent.action.VIEW" />
      <category android:name="android.intent.category.DEFAULT" />
      <category android:name="android.intent.category.BROWSABLE" />
      <data android:scheme="http" />
      <data android:scheme="https" />
  </intent-filter>
  ```

- **[`CyberShieldAccessibilityService.kt`](app/src/main/java/com/badruddin/fypcybershield/service/CyberShieldAccessibilityService.kt)** — Keep as a **passive background monitor** (notifies for URLs detected in text without user tapping), but remove the heuristic pre-filter (`riskScore < 20` skip) — every detected URL now goes straight to ML since the ViewModel is already pure-ML.

---

## What the user sees after these changes

| Scenario | Before | After |
|---|---|---|
| Download APK from Chrome | FileObserver may not fire | DownloadManager broadcast fires reliably |
| Tap link in WhatsApp | Warning after browser opens | CyberShield appears in chooser, scans first |
| Tap link in any app | Only monitored messaging apps covered | ALL apps covered via intent filter |
| Accessibility service | URL read from screen text reactively | Still works as passive second layer |
