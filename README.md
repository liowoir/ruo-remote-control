# Ruo Remote Control（RRC）

低延遲的遠端桌面／遠端遊戲串流。Windows 電腦分享畫面，可以用 Windows 電腦或 Android 手機連線操作。

## 下載

到 [Releases](../../releases/latest) 下載最新版：

- `RRC.exe`：Windows（分享畫面與連線都用這一個）
- `RRC-Android.apk`：Android 手機

## 安裝（Windows）

1. 執行 `RRC.exe`（如果 Windows 顯示保護畫面，按「其他資訊」→「仍要執行」）。
2. 按「安裝到這台電腦…」並允許系統管理員權限。之後登入 Windows 就會自動在背景分享畫面。
3. 打開「設定…」，按「Google 登入」。登入後這台電腦只接受同一個 Google 帳號的裝置連入。

分享畫面的電腦需要 NVIDIA 顯示卡。

## 連線

- 打開 RRC，清單會列出同一個網路裡、同一個 Google 帳號的電腦，點兩下就能連線。
- 不在同一個網路時，兩邊都裝 Tailscale 並登入同一個帳號即可。
- 手機：安裝 APK，用同一個 Google 帳號登入，點電腦即可連線。

## 連線中的快捷鍵（Ctrl+Alt+Shift + 字母）

| 鍵 | 功能 |
|---|---|
| F | 全螢幕 |
| M | 放開／鎖定滑鼠 |
| S | 連線狀態 |
| D | 切換主機螢幕 |
| O | 設定 |
| Q | 中斷連線 |

## 傳檔案與剪貼簿

- 文字剪貼簿雙向同步；在一台複製檔案，到另一台貼上即可傳送。
- 把檔案拖進連線視窗，會存到對方的「下載\RRC」。
- 手機：在任何 App 按「分享」→「傳到電腦（RRC）」。

## 更新與移除

- 會自動檢查更新；也可以在清單上對電腦按右鍵「推送更新到這台」。
- 移除：命令列執行 `RRC.exe --uninstall`。

## 從原始碼建置

```bat
build.bat            :: Windows → bin\RRC.exe
build-android.bat    :: Android → bin\flux-android.apk
```
