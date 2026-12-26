package com.flux.app;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.List;

/** "Share -> Flux": sends photos/files from any app to the connected PC (saved in Downloads\Flux there). */
public class ShareActivity extends Activity {
    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        Flux app = Flux.get();
        Intent in = getIntent();
        List<Uri> uris = new ArrayList<>();
        if (Intent.ACTION_SEND.equals(in.getAction())) {
            Uri u = in.getParcelableExtra(Intent.EXTRA_STREAM);
            if (u != null) uris.add(u);
            else if (in.getStringExtra(Intent.EXTRA_TEXT) != null && app.state == Native.ST_CONNECTED) {
                // Shared text goes to the PC clipboard.
                String t = in.getStringExtra(Intent.EXTRA_TEXT);
                app.lastClipText = t;
                Native.offerText(t);
                Toast.makeText(this, "文字已放到電腦的剪貼簿", Toast.LENGTH_SHORT).show();
                finish();
                return;
            }
        } else if (Intent.ACTION_SEND_MULTIPLE.equals(in.getAction())) {
            ArrayList<Uri> list = in.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
            if (list != null) uris.addAll(list);
        }
        // Any app can start this screen: only files another app really shares (content://), never a path or our own data.
        uris.removeIf(u -> !"content".equals(u.getScheme()) || u.getAuthority() == null || u.getAuthority().contains(getPackageName()));
        if (app.state != Native.ST_CONNECTED) {
            Toast.makeText(this, "請先在 RRC 連線到電腦，再分享檔案", Toast.LENGTH_LONG).show();
            startActivity(new Intent(this, MainActivity.class));
        } else if (uris.isEmpty()) {
            Toast.makeText(this, "沒有可傳送的檔案", Toast.LENGTH_SHORT).show();
        } else if (app.pushUris(uris)) {
            Toast.makeText(this, "正在傳送 " + uris.size() + " 個檔案到電腦（下載\\RRC）", Toast.LENGTH_LONG).show();
        } else {
            Toast.makeText(this, "傳送失敗", Toast.LENGTH_SHORT).show();
        }
        finish();
    }
}
