package com.flux.app;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Signed control on the phone (core/trust.h, same rules as the PC's win/trustsync.cpp):
 *  - the account root is pinned locally ("trust_root") and never re-read from Drive;
 *  - certificates are cached locally and only ever added (deleting files in Drive revokes nothing);
 *  - a phone in controlled mode accepts only devices with a valid controller certificate;
 *  - a NEW phone asks the account's controllers for approval and shows the code.
 * Network methods must run off the UI thread.
 */
final class Trust {
    static final int ROLE_CONTROLLER = 1, ROLE_FULL_HOST = 4, KIND_FULL = 1;
    private static final String ZERO = "0000000000000000000000000000000000000000000000000000000000000000";

    private Trust() {}

    private static SharedPreferences p(Context c) { return c.getSharedPreferences("flux", Context.MODE_PRIVATE); }

    static boolean pinned(Context c) { return p(c).getString("trust_root", "").length() == 64; }

    private static String[] list(Context c, String key) {
        String s = p(c).getString(key, "");
        return s.isEmpty() ? new String[0] : s.split("\n");
    }

    static boolean valid(Context c, String subjectHex, int role) {
        if (!pinned(c) || subjectHex == null || subjectHex.length() != 64) return false;
        return Native.trustValid(p(c).getString("trust_root", ""), list(c, "trust_certs"), list(c, "trust_revokes"), subjectHex, role);
    }

    /** Controllers a phone in controlled mode accepts (only meaningful when pinned). */
    static String[] controllers(Context c) {
        return Native.trustSubjects(p(c).getString("trust_root", ""), list(c, "trust_certs"), list(c, "trust_revokes"), ROLE_CONTROLLER);
    }

    /** Hands this phone's certificate chain to the next connection (a one-way PC has no other way to learn it). */
    static void prepareBundle(Context c, String devicePkHex) {
        Native.trustBundle(p(c).getString("trust_root", ""), list(c, "trust_certs"), list(c, "trust_revokes"), devicePkHex);
    }

    /** The code to show while this phone waits for approval ("" if none). */
    static String pendingCode(Context c) { return p(c).getString("pend_code", ""); }

    private static String[] with(Context c, String key, List<String[]> notes) {
        Set<String> all = new LinkedHashSet<>();
        for (String s : list(c, key)) if (!s.isEmpty()) all.add(s);
        for (String[] n : notes) if (!n[1].isEmpty()) all.add(n[1]);
        return all.toArray(new String[0]);
    }

    /** Adds what Drive has to the local cache, keeping only entries a chain from the root leads to. */
    private static void merge(Context c, List<String[]> certNotes, List<String[]> revokeNotes) {
        List<String> certs = new ArrayList<>(), revokes = new ArrayList<>();
        for (String s : Native.trustPrune(p(c).getString("trust_root", ""), with(c, "trust_certs", certNotes), with(c, "trust_revokes", revokeNotes)))
            (s.startsWith("c ") ? certs : revokes).add(s.substring(2));
        String cs = String.join("\n", certs), rs = String.join("\n", revokes);
        if (!cs.equals(p(c).getString("trust_certs", "")) || !rs.equals(p(c).getString("trust_revokes", "")))
            p(c).edit().putString("trust_certs", cs).putString("trust_revokes", rs).apply();
    }

    /** Syncs with the account's Drive: pins the root BUILT INTO this app (only when signed in to the owner's
     *  account; never a root read from Drive, which every device of the account can write), pulls certificates,
     *  and asks for approval while this phone is not a controller yet. */
    static synchronized void refresh(Context c, String devicePkHex, String deviceName) {
        GoogleAuth.Account acc = GoogleAuth.signedIn(c);
        if (acc == null) return;
        if (!pinned(c) && BuildConfig.TRUST_ROOT.length() == 64
                && Native.trustOwnerHash(acc.sub).equals(BuildConfig.TRUST_OWNER))
            p(c).edit().putString("trust_root", BuildConfig.TRUST_ROOT).apply();
        if (!pinned(c)) return;  // signed control is not on for this account / build
        List<String[]> certs = new ArrayList<>(), revokes = new ArrayList<>();
        if (GoogleAuth.listNotes(c, "cert-", certs) != null) return;
        GoogleAuth.listNotes(c, "revoke-", revokes);
        merge(c, certs, revokes);
        if (valid(c, devicePkHex, ROLE_CONTROLLER)) {
            if (p(c).contains("pend_code")) p(c).edit().remove("pend_code").remove("pend_ms").apply();
            return;
        }
        // Not approved yet: ask (again every 10 minutes while waiting).
        long now = System.currentTimeMillis();
        if (now - p(c).getLong("pend_ms", 0) < 600_000) return;
        String err = GoogleAuth.putNote(c, "req-" + KIND_FULL + "-" + devicePkHex, "h=" + ZERO + ";n=" + deviceName);
        if (err != null) return;
        String root = p(c).getString("trust_root", "");
        p(c).edit().putLong("pend_ms", now).putString("pend_code", Native.trustCode(KIND_FULL, devicePkHex, ZERO, root)).apply();
    }
}
