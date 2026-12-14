/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RadialGradient;
import android.graphics.Shader;
import android.graphics.Path;
import android.content.res.ColorStateList;
import android.graphics.drawable.RippleDrawable;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ImageView;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.FrameLayout;
import com.google.zxing.integration.android.IntentIntegrator;
import com.google.zxing.integration.android.IntentResult;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.Locale;

public class MainActivity extends Activity {
    private int ink, accent, muted;
    private int surface, bg, stroke;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private Vault vault;
    private LoginLockout loginLockout;
    private AlertDialog lockoutDialog;
    private TextView lockoutMessage;
    private final Runnable lockoutTicker = this::updateLockout;
    private JSONArray accounts;
    private LinearLayout list;
    private AccountReorderController reorderController;
    private boolean failed;
    private boolean resumed;
    private View noticeView;
    private AlertDialog unlockDialog;
    private boolean biometricInProgress;
    private android.os.CancellationSignal biometricCancellation;
    private int securityGeneration;
    private long lockDeadline;
    private static final long DEFAULT_LOCK_SECONDS = 300;
    private final Runnable lockTimer = this::lockIfExpired;
    private String pendingQr;
    private YubiKeyFlow yubiKeyFlow;
    private HmacKeyFlow hmacKeyFlow;
    private NfcTransferFlow nfcTransfer;
    private BackupFlow backupFlow;
    private int importedCount, skippedCount;
    private final java.util.List<CodeRow> rows = new java.util.ArrayList<>();
    private final Runnable tick = new Runnable() { public void run() { updateCodes(); handler.postDelayed(this, 1000); } };
    private static final class CodeRow {
        JSONObject account;
        TextView code, hint;
        ProgressBar progress;
        String currentCode = "";
    }

    @Override protected void attachBaseContext(android.content.Context base) { super.attachBaseContext(AppLanguage.wrap(base)); }

    @Override public void onCreate(Bundle state) {
        setTheme(R.style.AppTheme);
        super.onCreate(state);
        applyAppearance();
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        vault = new Vault(this);
        loginLockout = new LoginLockout(this);
        yubiKeyFlow = new YubiKeyFlow(this);
        hmacKeyFlow = new HmacKeyFlow(this);
        nfcTransfer = new NfcTransferFlow(this, new NfcTransferFlow.Host() {
            @Override public boolean canReceive() { return resumed && vault.hasPassword() && vault.isUnlocked() && loginLockout.remaining() == 0; }
            @Override public boolean importAccounts(byte[] data) { return receiveNfcAccounts(data); }
            @Override public boolean validateOutgoing(String data) {
                try { return validNfcAccounts(new JSONArray(data)); } catch (Exception e) { return false; }
            }
            @Override public void transferFinished(boolean sender) {
                if (sender) showNotice(getString(R.string.nfc_transfer_sent));
                else { renderAccounts(); new AppDialog.Builder(MainActivity.this).setTitle(getString(R.string.nfc_transfer_received_title))
                    .setMessage(getString(R.string.nfc_transfer_received, importedCount, skippedCount)).setPositiveButton("OK", null).show(); }
            }
        });
        backupFlow = new BackupFlow(this, new BackupFlow.Host() {
            @Override public boolean canOperate() { return resumed && vault.isUnlocked() && !failed && loginLockout.remaining() == 0; }
            @Override public byte[] exportAccounts() { return accounts.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8); }
            @Override public boolean importAccounts(byte[] data) { return importAccountData(data, false); }
            @Override public void importFinished() {
                renderAccounts(); new AppDialog.Builder(MainActivity.this).setTitle(getString(R.string.backup_import_finished))
                    .setMessage(getString(R.string.backup_import_counts, importedCount, skippedCount)).setPositiveButton("OK", null).show();
            }
        });
        if (vault.hasPassword()) { accounts = new JSONArray(); showLockedScreen(); }
        else {
            try { accounts = vault.load(); } catch (Exception e) { failed = true; accounts = new JSONArray(); }
            buildScreen();
            if (failed) new AppDialog.Builder(this).setTitle(getString(R.string.msg_nie_mozna_odczytac_kont)).setMessage(getString(R.string.msg_nie_udalo_sie_odszyfrowac_zapisanych_danych_dane)).setPositiveButton("OK", null).show();
        }
    }
    @Override protected void onResume() {
        super.onResume(); resumed = true; handler.removeCallbacks(tick);
        lockIfExpired();
        if (!vault.isUnlocked()) showUnlock(); else { handler.post(tick); handler.post(backupFlow::resume); }
        yubiKeyFlow.resume(); hmacKeyFlow.resume();
    }
    @Override protected void onDestroy() { handler.removeCallbacks(lockoutTicker); backupFlow.pause(); super.onDestroy(); }
    @Override protected void onPause() { resumed = false; backupFlow.pause(); nfcTransfer.stop(); handler.removeCallbacks(tick); yubiKeyFlow.pause(); hmacKeyFlow.pause(); super.onPause(); }
    @Override protected void onStop() {
        super.onStop();
        securityGeneration++;
        yubiKeyFlow.stop(); hmacKeyFlow.stop();
    }
    @Override public void onUserInteraction() {
        super.onUserInteraction();
        if (vault != null) { lockIfExpired(); resetLockTimer(); }
    }
    private long lockTimeoutMillis() {
        long seconds = getSharedPreferences("settings", MODE_PRIVATE).getLong("lock_timeout_seconds", DEFAULT_LOCK_SECONDS);
        return seconds * 1000L;
    }
    private void resetLockTimer() {
        handler.removeCallbacks(lockTimer);
        if (!vault.hasPassword() || !vault.isUnlocked()) { lockDeadline = 0; return; }
        long timeout = lockTimeoutMillis();
        lockDeadline = android.os.SystemClock.elapsedRealtime() + timeout;
        handler.postDelayed(lockTimer, timeout);
    }
    private void lockIfExpired() {
        if (lockDeadline == 0 || !vault.hasPassword() || !vault.isUnlocked()) return;
        long remaining = lockDeadline - android.os.SystemClock.elapsedRealtime();
        if (remaining > 0) { handler.removeCallbacks(lockTimer); handler.postDelayed(lockTimer, remaining); return; }
        lockApp();
        if (resumed) showUnlock();
    }
    private void lockApp() {
        lockDeadline = 0; securityGeneration++; backupFlow.pause(); nfcTransfer.stop(); handler.removeCallbacks(tick); handler.removeCallbacks(lockTimer);
        vault.lock(); accounts = new JSONArray(); rows.clear(); list = null;
        cancelBiometric(); AppDialog.dismissAll(this);
        yubiKeyFlow.stop(); hmacKeyFlow.stop();
        if (unlockDialog != null) { unlockDialog.dismiss(); unlockDialog = null; }
        showLockedScreen();
    }
    private void showLockedScreen() {
        LinearLayout root = column(); root.setGravity(Gravity.CENTER); root.setBackground(new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, AppAppearance.hud(this) ? new int[]{0xFF180908, bg, 0xFF080607} : new int[]{0xFF202D37, bg, 0xFF0A1117})); root.setPadding(dp(24), dp(24), dp(24), dp(24));
        ImageView title = new ImageView(this); title.setImageResource(AppAppearance.hud(this) ? R.drawable.ic_app_hud : R.drawable.ic_app); title.setContentDescription(getString(R.string.msg_logo_aplikacji)); root.addView(title, new LinearLayout.LayoutParams(dp(76), dp(76)));
        TextView label = text(getString(R.string.msg_twoje_kody_sa_chronione), 24, ink); label.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL)); label.setGravity(Gravity.CENTER); label.setPadding(0, dp(18), 0, dp(8)); root.addView(label);
        TextView detail = text(getString(R.string.msg_odblokuj_aplikacje_aby_kontynuowac), 14, muted); detail.setGravity(Gravity.CENTER); root.addView(detail);
        setContentView(root);
    }
    private void showUnlock() {
        if (isFinishing()) return;
        if (loginLockout.remaining() > 0) { showLoginLockout(); return; }
        if (unlockDialog != null) return;
        CredentialInput password = credentialInput(false);
        LinearLayout fields = column(); fields.setPadding(0, 0, 0, 0); fields.addView(password);
        if (vault.hasYubiKey() || vault.hasHmacKey()) {
            Button yubi = new Button(this); yubi.setAllCaps(false); yubi.setText(getString(R.string.msg_uzyj_yubikey_usb_nfc)); fields.addView(yubi);
            yubi.setOnClickListener(v -> { AppDialog.hideKeyboard(v); chooseUnlockMethod(); });
        }
        boolean biometricAvailable = vault.hasBiometric() && android.os.Build.VERSION.SDK_INT >= 28 && !loginLockout.biometricBlocked();
        AppDialog.Builder builder = new AppDialog.Builder(this).setTitle(getString(R.string.msg_odblokuj_aplikacje)).setView(fields).setCancelable(false)
            .setNegativeButton(getString(R.string.msg_wyjdz), (d, w) -> finish()).setPositiveButton(getString(R.string.msg_odblokuj), null);
        if (biometricAvailable) builder.setNeutralButton(getString(R.string.msg_odcisk_palca), null);
        else if (vault.hasBiometric() && loginLockout.biometricBlocked()) {
            String message = getString(R.string.biometric_blocked);
            if (loginLockout.biometricPermanent()) message += "\n\n" + getString(R.string.biometric_permanent_lockout);
            builder.setMessage(message);
        }
        unlockDialog = builder.create();
        unlockDialog.setOnShowListener(v -> {
            unlockDialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(button -> {
                char[] value = password.value();
                try { unlocked(vault.unlock(value)); }
                catch (Vault.InvalidPasswordException e) { passwordFailure(password); }
                catch (Exception e) { password.setError(getString(R.string.credential_incorrect_or_unavailable)); }
                finally { java.util.Arrays.fill(value, '\0'); }
            });
            if (biometricAvailable) unlockDialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(button -> { AppDialog.hideKeyboard(button); biometric(false); });
        });
        unlockDialog.show();
        AlertDialog currentDialog = unlockDialog;
        if (biometricAvailable) {
            handler.post(() -> {
                if (resumed && unlockDialog == currentDialog && currentDialog.isShowing() && !vault.isUnlocked() && !isFinishing()) biometric(false);
            });
        }
    }
    private void unlocked(JSONArray data) {
        if (loginLockout.remaining() > 0) { vault.lock(); showLoginLockout(); return; }
        loginLockout.success(true);
        accounts = data; if (unlockDialog != null) { unlockDialog.dismiss(); unlockDialog = null; }
        buildScreen(); resetLockTimer(); handler.removeCallbacks(tick); if (resumed) { handler.post(tick); handler.post(backupFlow::resume); }
        if (pendingQr != null) { String value = pendingQr; pendingQr = null; handleQr(value); }
    }
    private void biometric(boolean setup) {
        if (loginLockout.remaining() > 0) { showLoginLockout(); return; }
        if (loginLockout.biometricBlocked()) return;
        if (android.os.Build.VERSION.SDK_INT < 28) { error(getString(R.string.msg_odcisk_palca_wymaga_androida_9_lub_nowszego)); return; }
        if (biometricInProgress) return;
        try {
            javax.crypto.Cipher cipher = setup ? vault.biometricEncryptCipher() : vault.biometricDecryptCipher();
            android.os.CancellationSignal cancel = new android.os.CancellationSignal();
            android.hardware.biometrics.BiometricPrompt prompt = new android.hardware.biometrics.BiometricPrompt.Builder(this)
                .setTitle(setup ? getString(R.string.msg_wlacz_odblokowanie_biometryczne) : getString(R.string.msg_odblokuj_aplikacje))
                .setSubtitle(getString(R.string.msg_uzyj_biometrii_zapisanej_na_urzadzeniu))
                .setNegativeButton(getString(R.string.msg_anuluj), getMainExecutor(), (dialog, which) -> { finishBiometric(cancel); cancel.cancel(); }).build();
            biometricInProgress = true; biometricCancellation = cancel;
            prompt.authenticate(new android.hardware.biometrics.BiometricPrompt.CryptoObject(cipher), cancel, getMainExecutor(), new android.hardware.biometrics.BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationError(int errorCode, CharSequence errorMessage) {
                    if (finishBiometric(cancel)) handleBiometricError(errorCode);
                }
                @Override public void onAuthenticationSucceeded(android.hardware.biometrics.BiometricPrompt.AuthenticationResult result) {
                    if (!finishBiometric(cancel)) return;
                    try {
                        if (setup) { vault.saveBiometric(result.getCryptoObject().getCipher()); loginLockout.success(false); showNotice(getString(R.string.msg_odblokowanie_biometryczne_wlaczone)); }
                        else { JSONArray data = vault.unlockBiometric(result.getCryptoObject().getCipher()); unlocked(data); }
                    } catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_uzyc_biometrii_odblokuj_aplikacje)); }
                }
            });
        } catch (Exception e) { biometricInProgress = false; biometricCancellation = null; error(getString(R.string.msg_biometria_jest_niedostepna_lub_jej_konfiguracja_sie)); }
    }
    private void authorizeSensitive(String title, Runnable action) { authorizeSensitive(title, action, null); }
    private void authorizeSensitive(String title, Runnable action, Runnable onCancel) {
        if (!vault.hasBiometric()) { action.run(); return; }
        if (loginLockout.biometricBlocked()) { verifyBiometricFallback(action); return; }
        if (android.os.Build.VERSION.SDK_INT < 28 || biometricInProgress) return;
        final int request = securityGeneration;
        try {
            javax.crypto.Cipher cipher = vault.biometricDecryptCipher();
            android.os.CancellationSignal cancel = new android.os.CancellationSignal();
            android.hardware.biometrics.BiometricPrompt prompt = new android.hardware.biometrics.BiometricPrompt.Builder(this)
                .setTitle(title).setSubtitle(getString(R.string.msg_potwierdz_odciskiem_palca_aby_kontynuowac))
                .setNegativeButton(getString(R.string.msg_anuluj), getMainExecutor(), (dialog, which) -> {
                    boolean current = finishBiometric(cancel); cancel.cancel();
                    if (current) returnToSecuritySettings(onCancel, request);
                }).build();
            biometricInProgress = true; biometricCancellation = cancel;
            prompt.authenticate(new android.hardware.biometrics.BiometricPrompt.CryptoObject(cipher), cancel, getMainExecutor(), new android.hardware.biometrics.BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationError(int errorCode, CharSequence message) {
                    if (!finishBiometric(cancel)) return;
                    handleSensitiveBiometricError(errorCode, request, action, onCancel);
                }
                @Override public void onAuthenticationSucceeded(android.hardware.biometrics.BiometricPrompt.AuthenticationResult result) {
                    if (!finishBiometric(cancel)) return;
                    if (request != securityGeneration || !vault.isUnlocked() || !vault.hasBiometric() || isFinishing()) return;
                    try { vault.verifyBiometric(result.getCryptoObject().getCipher()); loginLockout.success(false); action.run(); }
                    catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_potwierdzic_odcisku_palca_operacja)); }
                }
            });
        } catch (Exception e) {
            biometricInProgress = false; biometricCancellation = null;
            error(getString(R.string.msg_nie_mozna_uzyc_odcisku_palca_sprawdz_ustawienia));
        }
    }
    private void handleSensitiveBiometricError(int code, int request, Runnable action, Runnable onCancel) {
        if (request != securityGeneration || !vault.isUnlocked() || isFinishing()) return;
        if (isBiometricLockout(code)) {
            loginLockout.biometricLockout(code == android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT);
            verifyBiometricFallback(action);
            return;
        }
        handleBiometricError(code);
        returnToSecuritySettings(onCancel, request);
    }
    private boolean isBiometricLockout(int code) {
        return code == android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT || code == android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT;
    }
    private boolean handleBiometricError(int code) {
        if (isBiometricLockout(code)) {
            loginLockout.biometricLockout(code == android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT);
            lockApp();
            if (resumed) showUnlock();
            return true;
        }
        if (code != android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED && code != android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_CANCELED)
            error(getString(R.string.biometric_unavailable));
        return false;
    }
    private void passwordFailure(CredentialInput input) {
        loginLockout.passwordFailure();
        if (loginLockout.remaining() > 0) showLoginLockout();
        else input.setError(getString(R.string.credential_incorrect));
    }
    private void showLoginLockout() {
        if (isFinishing()) return;
        if (lockoutDialog == null || !lockoutDialog.isShowing()) {
            lockApp();
            lockoutMessage = text("", 15, muted);
            lockoutDialog = new AppDialog.Builder(this).setTitle(getString(R.string.login_lockout_title)).setView(lockoutMessage)
                .setCancelable(false).setNegativeButton(getString(R.string.msg_wyjdz), (d, w) -> finish()).create();
            lockoutDialog.show();
        }
        updateLockout();
    }
    private void updateLockout() {
        handler.removeCallbacks(lockoutTicker);
        long remaining = loginLockout.remaining();
        if (remaining <= 0) {
            if (lockoutDialog != null) { lockoutDialog.dismiss(); lockoutDialog = null; }
            if (resumed && !isFinishing() && !vault.isUnlocked()) showUnlock();
            return;
        }
        long seconds = (remaining + 999) / 1000;
        String time = String.format(Locale.ROOT, "%02d:%02d", seconds / 60, seconds % 60);
        String message = getString(R.string.login_lockout_message, time);
        if (loginLockout.biometricPermanent()) message += "\n\n" + getString(R.string.biometric_permanent_lockout);
        if (lockoutMessage != null) lockoutMessage.setText(message);
        handler.postDelayed(lockoutTicker, 1000);
    }
    private void returnToSecuritySettings(Runnable onCancel, int request) {
        if (onCancel == null) return;
        handler.post(() -> {
            if (request == securityGeneration && vault.isUnlocked() && !isFinishing()) onCancel.run();
        });
    }
    private boolean finishBiometric(android.os.CancellationSignal signal) {
        if (biometricCancellation != signal) return false;
        biometricCancellation = null; biometricInProgress = false; return true;
    }
    private void cancelBiometric() {
        android.os.CancellationSignal signal = biometricCancellation;
        biometricCancellation = null; biometricInProgress = false;
        if (signal != null) signal.cancel();
    }
    private int themeColor(int color) { return AppAppearance.color(this, color); }
    private void applyAppearance() {
        ink = themeColor(0xFFE1EBF4); accent = AppAppearance.hud(this) ? themeColor(0xFF95BEDA) : 0xFF55C6FF; muted = themeColor(0xFF97ABBA);
        surface = themeColor(0xFF1E2830); bg = themeColor(0xFF0A1016); stroke = themeColor(0xFF3E505B);
        getWindow().setStatusBarColor(bg); getWindow().setNavigationBarColor(bg);
    }
    private void showAppearanceSettings() {
        String choice = AppAppearance.selected(this);
        String[] values = {AppAppearance.METAL, AppAppearance.HUD};
        String[] labels = {getString(R.string.appearance_metal), getString(R.string.appearance_hud)};
        int checked = java.util.Arrays.asList(values).indexOf(choice);
        new AppDialog.Builder(this).setTitle(getString(R.string.menu_appearance))
            .keepOpenOnItemSelection().setSingleChoiceItems(labels, checked, (dialog, which) -> {
                if (values[which].equals(AppAppearance.selected(this))) return;
                AppDialog.dismissAll(this); AppAppearance.save(this, values[which]); applyAppearance();
                buildScreen(); showMenu(null); showAppearanceSettings();
            }).setNegativeButton(getString(R.string.msg_anuluj), null).show();
    }
    private int dp(float v) { return (int) (v * getResources().getDisplayMetrics().density + .5f); }
    private GradientDrawable background(int color, int radius) { GradientDrawable d = new GradientDrawable(); d.setColor(color); d.setCornerRadius(dp(radius)); return d; }
    private GradientDrawable outlined(int color, int radius, int border) { GradientDrawable d = background(color, radius); d.setStroke(dp(1), border); return d; }
    private android.graphics.drawable.Drawable ripple(android.graphics.drawable.Drawable shape) { return new RippleDrawable(ColorStateList.valueOf(AppAppearance.hud(this) ? 0x55FF3333 : 0x428FC4FF), shape, null); }
    private TextView text(String s, int size, int color) { TextView v = new TextView(this); v.setText(s); v.setTextSize(size); v.setTextColor(color); return v; }
    private LinearLayout column() { LinearLayout l = new LinearLayout(this); l.setOrientation(LinearLayout.VERTICAL); return l; }
    private void reveal(View view, long delay) {
        view.setAlpha(0f); view.setTranslationY(dp(12));
        view.animate().alpha(1f).translationY(0).setDuration(420).setStartDelay(delay)
            .setInterpolator(new android.view.animation.DecelerateInterpolator()).start();
    }
    private void buildScreen() {
        LinearLayout root = column();
        root.setBackground(AppAppearance.tacticalBackground(this)); root.setPadding(dp(24), dp(14), dp(24), 0);

        LinearLayout top = new LinearLayout(this); top.setGravity(Gravity.CENTER_VERTICAL); root.addView(top);
        top.addView(BrandHeader.create(this), new LinearLayout.LayoutParams(0, -2, 1));
        TextView menu = text("☰", 26, accent); menu.setGravity(Gravity.CENTER); menu.setContentDescription(getString(R.string.msg_menu_aplikacji));
        menu.setBackground(ripple(AppAppearance.tacticalPanel(this, false, false)));
        top.addView(menu, new LinearLayout.LayoutParams(dp(48), dp(48))); menu.setOnClickListener(this::showMenu);

        View upperDivider = new View(this); upperDivider.setBackground(AppAppearance.sectionDivider(this));
        LinearLayout.LayoutParams upperParams = new LinearLayout.LayoutParams(-1, dp(8)); upperParams.topMargin = dp(12); root.addView(upperDivider, upperParams);
        ScrollView scroll = new ScrollView(this); scroll.setFillViewport(true); scroll.setClipToPadding(true); scroll.setVerticalScrollBarEnabled(false);
        scroll.setVerticalFadingEdgeEnabled(true); scroll.setFadingEdgeLength(dp(18));
        list = column(); list.setPadding(0, dp(8), 0, dp(4)); scroll.addView(list);
        reorderController = new AccountReorderController(this, list, scroll, this::reorderAccounts);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        View lowerDivider = new View(this); lowerDivider.setBackground(AppAppearance.sectionDivider(this));
        root.addView(lowerDivider, new LinearLayout.LayoutParams(-1, dp(8)));
        Button add = new Button(this); add.setText(getString(R.string.msg_dodaj_konto)); add.setTextColor(0xFFFFFFFF); add.setTypeface(null, Typeface.BOLD); add.setAllCaps(false); add.setTextSize(18);
        add.setBackground(ripple(AppAppearance.tacticalPanel(this, true, false)));
        add.setTypeface(Typeface.create("sans-serif-condensed", Typeface.BOLD)); add.setLetterSpacing(.08f); add.setElevation(dp(5));
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, dp(58)); p.setMargins(0, dp(8), 0, dp(24)); root.addView(add, p); add.setEnabled(!failed); add.setOnClickListener(v -> addOptions());
        root.setOnApplyWindowInsetsListener((view, insets) -> {
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = insets.getInsets(android.view.WindowInsets.Type.systemBars() | android.view.WindowInsets.Type.displayCutout());
                view.setPadding(dp(24) + bars.left, dp(14) + bars.top, dp(24) + bars.right, bars.bottom);
            } else {
                view.setPadding(dp(24) + insets.getSystemWindowInsetLeft(), dp(14) + insets.getSystemWindowInsetTop(), dp(24) + insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            }
            return insets;
        });
        setContentView(root); renderAccounts(); reveal(top, 0); reveal(add, 140);
    }
    private final class Emblem extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        Emblem() { super(MainActivity.this); setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO); }
        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float cx = getWidth() / 2f, cy = getHeight() / 2f, r = Math.min(getWidth(), getHeight()) * .46f;
            paint.setShader(new RadialGradient(cx, cy, r, AppAppearance.hud(MainActivity.this) ? new int[]{0x997B221A, 0x433A100C, 0x00080607} : new int[]{0x99405C87, 0x432C4062, 0x000A1016}, null, Shader.TileMode.CLAMP));
            canvas.drawCircle(cx, cy, r, paint); paint.setShader(null);
            paint.setStyle(Paint.Style.STROKE); paint.setStrokeWidth(dp(1)); paint.setColor(AppAppearance.hud(MainActivity.this) ? 0x88D64734 : 0x885D7399); canvas.drawCircle(cx, cy, r * .68f, paint);
            paint.setColor(AppAppearance.hud(MainActivity.this) ? 0x669C3227 : 0x66748CB8); canvas.drawCircle(cx, cy, r * .53f, paint);
            Path shield = new Path(); shield.moveTo(cx, cy - r * .40f); shield.cubicTo(cx + r * .17f, cy - r * .32f, cx + r * .29f, cy - r * .31f, cx + r * .29f, cy - r * .25f);
            shield.lineTo(cx + r * .29f, cy + r * .02f); shield.cubicTo(cx + r * .29f, cy + r * .23f, cx + r * .11f, cy + r * .35f, cx, cy + r * .40f);
            shield.cubicTo(cx - r * .11f, cy + r * .35f, cx - r * .29f, cy + r * .23f, cx - r * .29f, cy + r * .02f); shield.lineTo(cx - r * .29f, cy - r * .25f); shield.close();
            paint.setStyle(Paint.Style.FILL); paint.setColor(themeColor(0xFF293B5B)); canvas.drawPath(shield, paint);
            paint.setStyle(Paint.Style.STROKE); paint.setStrokeWidth(dp(1.5f)); paint.setColor(themeColor(0xFFA7C8F7)); canvas.drawPath(shield, paint);
            paint.setStyle(Paint.Style.FILL); paint.setColor(themeColor(0xFFD5E6FF)); canvas.drawCircle(cx, cy - r * .07f, r * .055f, paint); canvas.drawRoundRect(cx - r * .025f, cy - r * .035f, cx + r * .025f, cy + r * .14f, dp(2), dp(2), paint);
        }
    }
    private void showMenu(View anchor) {
        new AppDialog.Builder(this).setTitle(getString(R.string.msg_menu_aplikacji)).setCompactItems()
            .keepOpenOnItemSelection().setItems(new String[]{getString(R.string.msg_zabezpieczenie_dostepu), getString(R.string.nfc_transfer_title), getString(R.string.backup_title), getString(R.string.support_title), getString(R.string.menu_appearance), getString(R.string.menu_language), getString(R.string.help_title), getString(R.string.msg_o_aplikacji)}, new int[]{R.drawable.ic_security, R.drawable.ic_transfer, R.drawable.ic_backup, R.drawable.ic_support, R.drawable.ic_theme, R.drawable.ic_language, R.drawable.ic_help, R.drawable.ic_info}, (dialog, which) -> {
                if (which == 0) authorizeSensitive(getString(R.string.msg_zabezpieczenie_dostepu), this::securitySettings);
                else if (which == 1) nfcTransferMenu();
                else if (which == 2) backupMenu();
                else if (which == 3) showSupport();
                else if (which == 4) showAppearanceSettings();
                else if (which == 5) showLanguageSettings();
                else if (which == 6) showHelp(); else showAbout();
            }).setNegativeButton(getString(R.string.msg_zamknij), null).show();
    }
    private void showSupport() {
        boolean configured = SupportLink.validUrl(getString(R.string.support_coffee_url)) != null || SupportLink.validUrl(getString(R.string.support_beer_url)) != null;
        new AppDialog.Builder(this).setTitle(getString(R.string.support_title)).setMessage(getString(configured ? R.string.support_intro : R.string.support_intro_unavailable))
            .keepOpenOnItemSelection().setItems(new String[]{getString(R.string.support_coffee), getString(R.string.support_beer)},
                new int[]{R.drawable.ic_coffee, R.drawable.ic_beer}, (dialog, which) -> openSupport(which == 0 ? R.string.support_coffee_url : R.string.support_beer_url))
            .setNegativeButton(getString(R.string.msg_zamknij), null).show();
    }
    private void openSupport(int resource) {
        String url = SupportLink.validUrl(getString(resource));
        if (url == null) {
            new AppDialog.Builder(this).setTitle(getString(R.string.support_title)).setMessage(getString(R.string.support_unavailable))
                .setPositiveButton(getString(R.string.msg_zamknij), null).show(); return;
        }
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url)); intent.addCategory(Intent.CATEGORY_BROWSABLE); startActivity(intent);
        } catch (android.content.ActivityNotFoundException | SecurityException e) {
            new AppDialog.Builder(this).setTitle(getString(R.string.support_title)).setMessage(getString(R.string.support_no_browser))
                .setPositiveButton(getString(R.string.msg_zamknij), null).show();
        }
    }
    private void showHelp() {
        int[] titles = {R.string.help_add_title, R.string.help_codes_title, R.string.help_protection_title,
            R.string.help_keys_title, R.string.help_backup_title, R.string.help_nfc_title, R.string.help_language_title, R.string.help_privacy_title,
            R.string.privacy_policy_title};
        int[] details = {R.string.help_add_detail, R.string.help_codes_detail, R.string.help_protection_detail,
            R.string.help_keys_detail, R.string.help_backup_detail, R.string.help_nfc_detail, R.string.help_language_detail, R.string.help_privacy_detail};
        String[] labels = new String[titles.length];
        for (int i = 0; i < titles.length; i++) labels[i] = getString(titles[i]);
        new AppDialog.Builder(this).setTitle(getString(R.string.help_title)).setMessage(getString(R.string.help_intro))
            .keepOpenOnItemSelection().setItems(labels, (dialog, index) -> {
                if (index == details.length) { showPrivacyPolicy(); return; }
                new AppDialog.Builder(this).setTitle(getString(titles[index]))
                    .setMessage(getString(details[index]))
                    .setNegativeButton(getString(R.string.help_back), null)
                    .setPositiveButton(getString(R.string.msg_zamknij), null).show();
            })
            .setNegativeButton(getString(R.string.msg_zamknij), null).show();
    }
    private void showPrivacyPolicy() {
        String language = getResources().getConfiguration().getLocales().get(0).getLanguage();
        String file = "pl".equals(language) ? "privacy_policy_pl.txt" : "privacy_policy_en.txt";
        try (java.io.InputStream in = getAssets().open(file); java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096]; int count;
            while ((count = in.read(buffer)) != -1) out.write(buffer, 0, count);
            new AppDialog.Builder(this).setTitle(getString(R.string.privacy_policy_title))
                .setMessage(out.toString("UTF-8")).setPositiveButton(getString(R.string.msg_zamknij), null).show();
        } catch (java.io.IOException e) { error(getString(R.string.privacy_policy_unavailable)); }
    }
    private void backupMenu() {
        new AppDialog.Builder(this).setTitle(getString(R.string.backup_title)).setMessage(getString(R.string.backup_intro))
            .keepOpenOnItemSelection().setItems(new String[]{getString(R.string.backup_export), getString(R.string.backup_import)}, (d, which) -> {
                if (which == 0) {
                    if (accounts.length() == 0) { error(getString(R.string.nfc_transfer_no_accounts)); return; }
                    Runnable choose = () -> backupFlow.choose(true);
                    if (vault.hasBiometric()) authorizeSensitive(getString(R.string.backup_export), choose);
                    else if (vault.hasPassword()) verifyPassword(choose);
                    else choose.run();
                } else if (accounts.length() == 0 && !vault.hasPassword()) {
                    new AppDialog.Builder(this).setTitle(getString(R.string.msg_zabezpiecz_swoje_kody))
                        .setMessage(getString(R.string.msg_dane_kont_sa_szyfrowane_na_urzadzeniu_ale))
                        .setPositiveButton(getString(R.string.msg_zabezpieczenie_dostepu), (dialog, button) -> chooseCredentialSetup(() -> backupFlow.choose(false)))
                        .setNeutralButton(getString(R.string.msg_kontynuuj_bez_hasla), (dialog, button) -> backupFlow.choose(false))
                        .setNegativeButton(getString(R.string.msg_anuluj), null).show();
                } else backupFlow.choose(false);
            }).setNegativeButton(getString(R.string.msg_anuluj), null).show();
    }
    private void nfcTransferMenu() {
        new AppDialog.Builder(this).setTitle(getString(R.string.nfc_transfer_title)).setMessage(getString(R.string.nfc_transfer_intro))
            .keepOpenOnItemSelection().setItems(new String[]{getString(R.string.nfc_transfer_send), getString(R.string.nfc_transfer_receive)}, (d, which) -> {
                if (which == 0) {
                    if (accounts.length() == 0) { error(getString(R.string.nfc_transfer_no_accounts)); return; }
                    Runnable start = () -> nfcTransfer.start(true, accounts.toString());
                    if (vault.hasBiometric()) authorizeSensitive(getString(R.string.nfc_transfer_send), start);
                    else if (vault.hasPassword()) verifyPassword(start);
                    else start.run();
                } else {
                    if (!vault.hasPassword()) {
                        new AppDialog.Builder(this).setTitle(getString(R.string.nfc_transfer_title)).setMessage(getString(R.string.nfc_transfer_password_required))
                            .setNegativeButton(getString(R.string.msg_anuluj), null).setPositiveButton(getString(R.string.msg_zabezpieczenie_dostepu), (dialog, button) -> securitySettings()).show();
                    } else nfcTransfer.start(false, null);
                }
            }).setNegativeButton(getString(R.string.msg_anuluj), null).show();
    }
    private boolean validNfcAccounts(JSONArray incoming) {
        if (incoming.length() == 0 || incoming.length() > 1000) return false;
        try {
            for (int i = 0; i < incoming.length(); i++) {
                JSONObject item = incoming.getJSONObject(i);
                java.util.Iterator<String> keys = item.keys();
                while (keys.hasNext()) if (!NfcTransferProtocol.knownField(keys.next())) return false;
                for (String field : new String[]{"name", "issuer", "secret", "type", "algorithm"})
                    if (!(item.opt(field) instanceof String)) return false;
                for (String field : new String[]{"digits", "period"})
                    if (!(item.opt(field) instanceof Integer || item.opt(field) instanceof Long)) return false;
                String name = item.getString("name"), issuer = item.getString("issuer"), secret = item.getString("secret"), type = item.getString("type");
                if (name.length() > 256 || issuer.length() > 256 || secret.length() > 4096) return false;
                if ("hotp".equals(type)) {
                    if (!(item.opt("counter") instanceof Integer || item.opt("counter") instanceof Long)) return false;
                } else if (item.has("counter")) return false;
                long digits = item.getLong("digits"), period = item.getLong("period");
                if (digits < Integer.MIN_VALUE || digits > Integer.MAX_VALUE || period < Integer.MIN_VALUE || period > Integer.MAX_VALUE) return false;
                account(name, issuer, secret, item.getString("algorithm"), (int) digits, (int) period, type, "hotp".equals(type) ? item.getLong("counter") : 0);
            }
            return true;
        } catch (Exception e) { return false; }
    }
    private boolean receiveNfcAccounts(byte[] data) { return importAccountData(data, true); }
    private boolean importAccountData(byte[] data, boolean requireProtection) {
        if (!resumed || failed || (requireProtection && !vault.hasPassword()) || !vault.isUnlocked() || loginLockout.remaining() > 0) return false;
        try {
            java.nio.charset.CharsetDecoder decoder = java.nio.charset.StandardCharsets.UTF_8.newDecoder();
            String input = decoder.decode(java.nio.ByteBuffer.wrap(data)).toString();
            JSONArray incoming = new JSONArray(input), updated = new JSONArray(accounts.toString());
            if (incoming.length() == 0 || (requireProtection && !validNfcAccounts(incoming))) return false;
            int added = 0, skipped = 0;
            java.util.HashMap<String, JSONObject> existing = new java.util.HashMap<>();
            for (int i = 0; i < updated.length(); i++) { JSONObject item = updated.getJSONObject(i); existing.put(nfcAccountIdentity(item), item); }
            for (int i = 0; i < incoming.length(); i++) {
                JSONObject item = incoming.getJSONObject(i);
                String name = requireProtection ? item.getString("name") : item.optString("name");
                String issuer = requireProtection ? item.getString("issuer") : item.optString("issuer"), secret = item.getString("secret");
                if (requireProtection && (name.length() > 256 || issuer.length() > 256 || secret.length() > 4096)) return false;
                String type = requireProtection ? item.getString("type") : item.optString("type", "totp"); if (!requireProtection && type.isEmpty()) type = "totp";
                String algorithm = requireProtection ? item.getString("algorithm") : item.optString("algorithm", "SHA1");
                int digits = requireProtection ? item.getInt("digits") : item.optInt("digits", 6), period = requireProtection ? item.getInt("period") : item.optInt("period", 30);
                boolean legacyName = !requireProtection && issuer.trim().isEmpty() && !name.trim().isEmpty();
                JSONObject candidate = account(name, legacyName ? name : issuer, secret, algorithm, digits, period, type, "hotp".equals(type) ? item.getLong("counter") : 0);
                if (legacyName) candidate.put("issuer", "");
                String identity = nfcAccountIdentity(candidate);
                JSONObject duplicate = existing.get(identity);
                if (duplicate != null) {
                    if (requireProtection && (!duplicate.optString("algorithm", "SHA1").equals(candidate.getString("algorithm"))
                            || duplicate.optInt("digits", 6) != candidate.getInt("digits")
                            || duplicate.optInt("period", 30) != candidate.getInt("period"))) return false;
                    skipped++; continue;
                }
                existing.put(identity, candidate); updated.put(candidate); added++;
            }
            if (!resumed || failed || (requireProtection && !vault.hasPassword()) || !vault.isUnlocked() || loginLockout.remaining() > 0) return false;
            vault.save(updated); accounts = updated; importedCount = added; skippedCount = skipped; return true;
        } catch (Exception e) { return false; }
    }
    private String nfcAccountIdentity(JSONObject account) throws Exception {
        String secret = android.util.Base64.encodeToString(Otp.decodeBase32(account.getString("secret")), android.util.Base64.NO_WRAP);
        String type = account.optString("type", "totp"); if (type.isEmpty()) type = "totp";
        return new JSONArray().put(account.optString("issuer")).put(account.optString("name"))
            .put(type).put(secret).toString();
    }
    private void showLanguageSettings() {
        String choice = AppLanguage.preference(this);
        String[] values = {AppLanguage.SYSTEM, AppLanguage.ENGLISH, AppLanguage.POLISH};
        String[] labels = {getString(R.string.language_system), "English", "Polski"};
        int checked = java.util.Arrays.asList(values).indexOf(choice);
        new AppDialog.Builder(this).setTitle(getString(R.string.menu_language))
            .keepOpenOnItemSelection().setSingleChoiceItems(labels, new int[]{R.drawable.ic_language, R.drawable.flag_gb, R.drawable.flag_pl}, checked, (dialog, which) -> {
                AppDialog.dismissAll(this); AppLanguage.save(this, values[which]); AppLanguage.apply(this); buildScreen(); showMenu(null); showLanguageSettings();
            }).setNegativeButton(getString(R.string.msg_anuluj), null).show();
    }
    private void startFido(boolean setup) {
        try {
            java.util.List<byte[]> ids = vault.fidoCredentialIds();
            yubiKeyFlow.start(setup, vault.fidoSalt(), ids, (credential, salt, response) -> {
                if (setup) {
                    if (!vault.isUnlocked()) throw new IllegalStateException("Sejf jest zablokowany");
                    vault.registerYubiKey(credential, salt, response, nextKeyName(vault.fidoKeys(), "FIDO2 "));
                    showNotice(getString(R.string.msg_klucz_dodany_sprawdz_odblokowanie_zachowaj_haslo));
                } else unlocked(vault.unlockYubiKey(credential, response));
            });
        } catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_otworzyc_ustawien_fido2)); }
    }
    private String nextKeyName(JSONArray keys, String prefix) throws Exception {
        int number = 1;
        while (true) {
            String name = prefix + number; boolean used = false;
            for (int i = 0; i < keys.length(); i++) if (name.equals(keys.getJSONObject(i).optString("name"))) { used = true; break; }
            if (!used) return name;
            number++;
        }
    }
    private void chooseKeyMethod(boolean setup) {
        android.widget.RadioGroup group = new android.widget.RadioGroup(this); group.setOrientation(LinearLayout.VERTICAL);
        android.widget.RadioButton fido = new android.widget.RadioButton(this); fido.setText("FIDO2"); fido.setId(View.generateViewId()); group.addView(fido, new android.widget.RadioGroup.LayoutParams(-1, -2));
        android.widget.RadioButton hmac = new android.widget.RadioButton(this); hmac.setText("HMAC"); hmac.setId(View.generateViewId()); group.addView(hmac, new android.widget.RadioGroup.LayoutParams(-1, -2)); group.check(fido.getId());
        new AppDialog.Builder(this).setTitle(setup ? getString(R.string.msg_wybierz_metode_klucza) : getString(R.string.msg_odblokuj_kluczem))
            .setMessage(getString(R.string.msg_fido2_jest_domyslne_hmac_wymaga_wczesniej_skonfigurowanego))
            .setView(group).setNegativeButton(getString(R.string.msg_anuluj), null).setPositiveButton(getString(R.string.msg_dalej), (d, w) -> {
                if (group.getCheckedRadioButtonId() == fido.getId()) startFido(setup);
                else if (setup) startHmac(true, -1); else chooseHmacKey();
            }).show();
    }
    private void chooseUnlockMethod() {
        if (vault.hasYubiKey() && vault.hasHmacKey()) chooseKeyMethod(false);
        else if (vault.hasYubiKey()) startFido(false); else chooseHmacKey();
    }
    private void chooseHmacKey() {
        try {
            JSONArray keys = vault.hmacKeys();
            if (keys.length() == 1) { startHmac(false, 0); return; }
            String[] names = new String[keys.length()];
            for (int i = 0; i < names.length; i++) names[i] = keys.getJSONObject(i).getString("name");
            new AppDialog.Builder(this).setTitle(getString(R.string.msg_wybierz_klucz_hmac)).setItems(names, (d, index) -> startHmac(false, index)).setNegativeButton(getString(R.string.msg_anuluj), null).show();
        } catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_odczytac_kluczy_hmac)); }
    }
    private void startHmac(boolean setup, int index) {
        try {
            byte[] challenge = setup ? vault.newHmacChallenge() : vault.hmacChallenge(index);
            int slot = setup ? 0 : vault.hmacSlot(index);
            hmacKeyFlow.start(challenge, slot, setup, (sent, response, selected) -> {
                if (setup) {
                    if (!vault.isUnlocked()) throw new IllegalStateException("Sejf jest zablokowany");
                    vault.registerHmacKey(sent, response, selected, nextKeyName(vault.hmacKeys(), "HMAC "));
                    showNotice(getString(R.string.msg_klucz_dodany_sprawdz_odblokowanie_zachowaj_haslo));
                } else unlocked(vault.unlockHmacKey(index, response));
            });
        } catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_otworzyc_ustawien_klucza_hmac)); }
    }
    private void securitySettings() {
        if (!vault.hasPassword()) { chooseCredentialSetup(null); return; }
        java.util.ArrayList<String> options = new java.util.ArrayList<>(); options.add(getString(R.string.credential_change)); options.add(getString(R.string.credential_disable));
        if (android.os.Build.VERSION.SDK_INT >= 28) options.add(vault.hasBiometric() ? getString(R.string.msg_wylacz_odcisk_palca) : getString(R.string.msg_wlacz_odcisk_palca));
        options.add(getString(R.string.msg_czas_automatycznej_blokady));
        options.add(getString(R.string.msg_dodaj_klucz_bezpieczenstwa));
        if (vault.hasYubiKey() || vault.hasHmacKey()) options.add(getString(R.string.msg_usun_klucz_bezpieczenstwa));
        boolean biometricAtOpen = vault.hasBiometric(), keysAtOpen = vault.hasYubiKey() || vault.hasHmacKey();
        AppDialog securityDialog = new AppDialog.Builder(this).setTitle(getString(R.string.msg_zabezpieczenie_dostepu)).keepOpenOnItemSelection().setItems(options.toArray(new String[0]), (d, which) -> {
            String choice = options.get(which);
            if (choice.equals(getString(R.string.credential_change))) confirmSecurityAction(() -> chooseCredentialSetup(null));
            else if (choice.equals(getString(R.string.credential_disable))) confirmSecurityAction(() -> new AppDialog.Builder(this).setTitle(getString(R.string.msg_wylaczyc_haslo))
                .setMessage(getString(R.string.msg_kody_beda_dostepne_po_otwarciu_aplikacji_biometria))
                .setNegativeButton(getString(R.string.msg_anuluj), null).setPositiveButton(getString(R.string.msg_wylacz), (dialog, button) -> {
                    try { vault.disablePassword(accounts); resetLockTimer(); showNotice(getString(R.string.msg_haslo_wylaczone)); }
                    catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_wylaczyc_hasla)); }
                }).show());
            else if (choice.equals(getString(R.string.msg_wlacz_odcisk_palca))) verifyPassword(() -> biometric(true));
            else if (choice.equals(getString(R.string.msg_wylacz_odcisk_palca))) authorizeSensitive(choice, () -> {
                try { vault.disableBiometric(); showNotice(getString(R.string.msg_odblokowanie_biometryczne_wylaczone)); }
                catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_zmienic_ustawienia)); }
            }, null);
            else if (choice.equals(getString(R.string.msg_czas_automatycznej_blokady))) lockTimeoutSettings();
            else if (choice.equals(getString(R.string.msg_dodaj_klucz_bezpieczenstwa))) confirmSecurityAction(() -> chooseKeyMethod(true));
            else confirmSecurityAction(this::chooseKeyToRemove);
        }).setNegativeButton(getString(R.string.msg_anuluj), null).create();
        securityDialog.setOnShowListener(ignored -> securityDialog.getWindow().getDecorView().getViewTreeObserver().addOnWindowFocusChangeListener(hasFocus -> {
            if (!hasFocus) return;
            handler.post(() -> {
                if (!securityDialog.isShowing() || !resumed || isFinishing() || !vault.isUnlocked()) return;
                if (!vault.hasPassword() || biometricAtOpen != vault.hasBiometric() || keysAtOpen != (vault.hasYubiKey() || vault.hasHmacKey())) {
                    securityDialog.dismiss();
                    if (vault.hasPassword()) securitySettings();
                }
            });
        }));
        securityDialog.show();
    }
    private void confirmSecurityAction(Runnable action) {
        if (vault.hasBiometric()) action.run(); else verifyPassword(action);
    }
    private void lockTimeoutSettings() {
        String[] labels = {getString(R.string.msg_1_minuta), getString(R.string.msg_5_minut), getString(R.string.msg_10_minut), getString(R.string.msg_15_minut)};
        long[] values = {60, 300, 600, 900};
        long current = getSharedPreferences("settings", MODE_PRIVATE).getLong("lock_timeout_seconds", DEFAULT_LOCK_SECONDS);
        int checked = -1;
        for (int i = 0; i < values.length; i++) if (values[i] == current) checked = i;
        new AppDialog.Builder(this).setTitle(getString(R.string.msg_czas_automatycznej_blokady))
            .setMessage(getString(R.string.msg_aplikacja_blokuje_sie_po_wybranym_czasie_bezczynnosci))
            .setSingleChoiceItems(labels, checked, (d, which) -> {
                getSharedPreferences("settings", MODE_PRIVATE).edit().putLong("lock_timeout_seconds", values[which]).apply();
                resetLockTimer(); showNotice(getString(R.string.msg_czas_blokady) + labels[which]);
            }).setNegativeButton(getString(R.string.msg_anuluj), null).show();
    }
    private void chooseKeyToRemove() {
        try {
            JSONArray fido = vault.fidoKeys(), hmac = vault.hmacKeys(); String[] names = new String[fido.length() + hmac.length()];
            for (int i = 0; i < fido.length(); i++) names[i] = fido.getJSONObject(i).getString("name") + " · FIDO2";
            for (int i = 0; i < hmac.length(); i++) names[fido.length() + i] = hmac.getJSONObject(i).getString("name") + " · HMAC";
            new AppDialog.Builder(this).setTitle(getString(R.string.msg_usun_klucz_bezpieczenstwa)).setItems(names, (d, index) -> {
                try { if (index < fido.length()) vault.removeYubiKey(index); else vault.removeHmacKey(index - fido.length()); showNotice(getString(R.string.msg_klucz_usuniety_z_aplikacji)); }
                catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_usunac_klucza)); }
            }).setNegativeButton(getString(R.string.msg_anuluj), null).show();
        } catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_odczytac_kluczy)); }
    }
    private void verifyBiometricFallback(Runnable action) {
        String message = getString(R.string.biometric_fallback_password);
        if (loginLockout.biometricPermanent()) message += "\n\n" + getString(R.string.biometric_permanent_lockout);
        verifyPassword(action, message, true);
    }
    private CredentialInput credentialInput(boolean current) {
        String type = vault.credentialType();
        int hint = "pin".equals(type) ? R.string.credential_pin : "pattern".equals(type) ? R.string.credential_pattern : (current ? R.string.msg_obecne_haslo : R.string.msg_haslo);
        return new CredentialInput(this, type, getString(hint));
    }
    private void verifyPassword(Runnable action) { verifyPassword(action, null, false); }
    private void verifyPassword(Runnable action, String message, boolean restoreBiometric) {
        CredentialInput input = credentialInput(true);
        LinearLayout fields = column(); fields.setPadding(0, 0, 0, 0); fields.addView(input);
        AlertDialog dialog = new AppDialog.Builder(this).setTitle(getString(R.string.credential_confirm)).setMessage(message).setView(fields).setNegativeButton(getString(R.string.msg_anuluj), null).setPositiveButton(getString(R.string.msg_potwierdz), null).create();
        dialog.setOnShowListener(v -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(button -> {
            char[] value = input.value();
            try { vault.verifyPassword(value); if (!vault.isUnlocked() || loginLockout.remaining() > 0) return; loginLockout.success(restoreBiometric); dialog.dismiss(); action.run(); }
            catch (Vault.InvalidPasswordException e) { passwordFailure(input); }
            catch (Exception e) { input.setError(getString(R.string.credential_incorrect_or_unavailable)); }
            finally { java.util.Arrays.fill(value, '\0'); }
        })); dialog.show();
    }
    private void chooseCredentialSetup(Runnable onSuccess) {
        new AppDialog.Builder(this).setTitle(getString(R.string.credential_choose))
            .setMessage(getString(R.string.credential_choice_notice))
            .keepOpenOnItemSelection().setItems(new String[]{getString(R.string.msg_haslo), getString(R.string.credential_pin), getString(R.string.credential_pattern)}, (d, which) -> {
                Runnable done = () -> { d.dismiss(); if (onSuccess != null) onSuccess.run(); };
                if (which == 0) passwordSetup(done); else simpleCredentialSetup(which == 1 ? "pin" : "pattern", done);
            }).setNegativeButton(getString(R.string.msg_anuluj), null).show();
    }
    private void simpleCredentialSetup(String type, Runnable onSuccess) {
        if ("pattern".equals(type)) { patternSetup(onSuccess); return; }
        LinearLayout fields=column();
        CredentialInput first=new CredentialInput(this, type, getString(R.string.credential_new_pin)); fields.addView(first);
        CredentialInput second=new CredentialInput(this, type, getString(R.string.credential_repeat_pin)); fields.addView(second);
        TextView note=text(getString(R.string.credential_change_warning), 13, muted); note.setPadding(0, dp(12), 0, 0); fields.addView(note);
        AlertDialog dialog=new AppDialog.Builder(this).setTitle(getString(R.string.credential_set_pin)).setView(fields)
            .setNegativeButton(getString(R.string.msg_anuluj), null).setPositiveButton(getString(R.string.msg_zapisz), null).create();
        dialog.setOnShowListener(v -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(button -> {
            char[] value=first.value(), confirm=second.value();
            try {
                if (!CredentialPolicy.validPin(value)) { first.setError(getString(R.string.credential_pin_rule)); return; }
                if (!java.util.Arrays.equals(value, confirm)) { second.setError(getString(R.string.credential_no_match)); return; }
                vault.setPassword(value, accounts, type); resetLockTimer(); dialog.dismiss(); showNotice(getString(R.string.credential_saved)); if(onSuccess!=null) onSuccess.run();
            } catch(Exception e) { error(getString(R.string.credential_save_failed)); }
            finally { java.util.Arrays.fill(value, '\0'); java.util.Arrays.fill(confirm, '\0'); }
        })); dialog.show();
    }
    private void patternSetup(Runnable onSuccess) {
        LinearLayout fields = column();
        CredentialInput first = new CredentialInput(this, "pattern", getString(R.string.credential_new_pattern));
        fields.addView(first);
        TextView note = text(getString(R.string.credential_change_warning), 13, muted);
        note.setPadding(0, dp(12), 0, 0); fields.addView(note);
        AlertDialog dialog = new AppDialog.Builder(this).setTitle(getString(R.string.credential_set_pattern)).setView(fields)
            .setNegativeButton(getString(R.string.msg_anuluj), null).setPositiveButton(getString(R.string.msg_dalej), null).create();
        final char[][] selected = {null};
        dialog.setOnDismissListener(v -> { if (selected[0] != null) java.util.Arrays.fill(selected[0], '\0'); });
        dialog.setOnShowListener(v -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(button -> {
            if (selected[0] == null) {
                char[] value = first.value();
                if (!CredentialPolicy.validPattern(value)) {
                    java.util.Arrays.fill(value, '\0');
                    first.setError(getString(R.string.credential_pattern_rule));
                    return;
                }
                selected[0] = value;
                CredentialInput confirmation = new CredentialInput(this, "pattern", getString(R.string.credential_repeat_pattern));
                fields.removeAllViews(); fields.addView(confirmation);
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).setText(R.string.msg_zapisz);
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(save -> {
                    char[] confirm = confirmation.value();
                    try {
                        if (!java.util.Arrays.equals(selected[0], confirm)) { confirmation.setError(getString(R.string.credential_no_match)); return; }
                        vault.setPassword(selected[0], accounts, "pattern"); resetLockTimer(); dialog.dismiss();
                        showNotice(getString(R.string.credential_saved)); if (onSuccess != null) onSuccess.run();
                    } catch (Exception e) { error(getString(R.string.credential_save_failed)); }
                    finally { java.util.Arrays.fill(confirm, '\0'); }
                });
            }
        }));
        dialog.show();
    }
    private void passwordSetup(Runnable onSuccess) {
        LinearLayout fields = column(); fields.setPadding(0, 0, 0, 0);
        EditText first = new EditText(this); first.setHint(getString(R.string.msg_nowe_haslo_minimum_8_znakow)); first.setSingleLine(true); first.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD); fields.addView(first);
        ProgressBar strength = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        strength.setMax(4); strength.setProgressBackgroundTintList(ColorStateList.valueOf(themeColor(0xFF33424B)));
        LinearLayout.LayoutParams strengthParams = new LinearLayout.LayoutParams(-1, dp(6)); strengthParams.setMargins(0, dp(4), 0, dp(8)); fields.addView(strength, strengthParams);
        TextView strengthLabel = text(getString(R.string.msg_sila_hasla_wpisz_haslo), 13, muted); fields.addView(strengthLabel);
        TextView requirements = text("", 13, muted); requirements.setPadding(0, dp(8), 0, dp(10)); requirements.setLineSpacing(dp(3), 1f); fields.addView(requirements);
        Runnable updateStrength = () -> {
            int flags = PasswordPolicy.requirements(first.getText());
            int length = PasswordPolicy.length(first.getText());
            int score = length == 0 ? 0 : flags != 31 ? 1 : length < 12 ? 2 : length < 16 ? 3 : 4;
            String[] labels = {getString(R.string.msg_wpisz_haslo), getString(R.string.msg_nie_spelnia_wymagan), getString(R.string.msg_podstawowa), getString(R.string.msg_dobra), getString(R.string.msg_wyzsza)};
            int[] colors = {muted, 0xFFFF8F9B, 0xFFFFC986, 0xFF9CC3FF, 0xFF8EDBB8};
            strength.setProgress(score); strength.setProgressTintList(ColorStateList.valueOf(colors[score]));
            strengthLabel.setText(getString(R.string.msg_sila_hasla) + labels[score] + getString(R.string.msg_ocena_orientacyjna)); strengthLabel.setTextColor(colors[score]);
            requirements.setText(((flags & 1) != 0 ? "✓" : "○") + getString(R.string.msg_co_najmniej_8_znakow)
                + ((flags & 2) != 0 ? "✓" : "○") + getString(R.string.msg_mala_litera) + ((flags & 4) != 0 ? "✓" : "○") + getString(R.string.msg_duza_litera)
                + ((flags & 8) != 0 ? "✓" : "○") + getString(R.string.msg_cyfra) + ((flags & 16) != 0 ? "✓" : "○") + getString(R.string.msg_znak_specjalny));
        };
        first.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence value, int start, int count, int after) { }
            @Override public void onTextChanged(CharSequence value, int start, int before, int count) { updateStrength.run(); }
            @Override public void afterTextChanged(android.text.Editable value) { }
        });
        updateStrength.run();
        EditText second = new EditText(this); second.setHint(getString(R.string.msg_powtorz_haslo)); second.setSingleLine(true); second.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD); fields.addView(second);
        TextView note = text(getString(R.string.msg_zapamietaj_haslo_jego_utrata_uniemozliwi_dostep_do), 13, muted); note.setPadding(0, dp(12), 0, 0); fields.addView(note);
        AlertDialog dialog = new AppDialog.Builder(this).setTitle(vault.hasPassword() ? getString(R.string.msg_zmien_haslo) : getString(R.string.msg_ustaw_haslo))
            .setView(fields).setNegativeButton(getString(R.string.msg_anuluj), null).setPositiveButton(getString(R.string.msg_zapisz), null).create();
        dialog.setOnShowListener(v -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(button -> {
            String value = first.getText().toString();
            if (!PasswordPolicy.valid(value)) { AppDialog.fieldError(first, getString(R.string.msg_spelnij_wszystkie_wymagania_hasla_widoczne_ponizej)); return; }
            if (!value.contentEquals(second.getText())) { AppDialog.fieldError(second, getString(R.string.msg_hasla_nie_sa_identyczne)); return; }
            char[] password = value.toCharArray();
            try { vault.setPassword(password, accounts, "password"); resetLockTimer(); dialog.dismiss(); showNotice(getString(R.string.msg_haslo_zostalo_zapisane)); if (onSuccess != null) onSuccess.run(); }
            catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_ustawic_hasla_dane_pozostaly)); }
            finally { java.util.Arrays.fill(password, '\0'); }
        })); dialog.show();
    }
    private void showAbout() {
        String version;
        try { version = getPackageManager().getPackageInfo(getPackageName(), 0).versionName; }
        catch (Exception e) { version = getString(R.string.msg_niedostepna); }
        AppDialog about = new AppDialog.Builder(this).setTitle(getString(R.string.msg_o_aplikacji))
            .setMessage(getString(R.string.app_name) + getString(R.string.msg_wersja) + version + getString(R.string.msg_prywatne_kody_uwierzytelniajace_dostepne_offline) + "\n\n© 2027 Robert Adrianowski - neomagic")
            .setNeutralButton(getString(R.string.open_source_licenses), null)
            .setPositiveButton(getString(R.string.msg_zamknij), null).create();
        about.setOnShowListener(d -> about.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> showOpenSourceLicenses()));
        about.show();
    }
    private void showOpenSourceLicenses() {
        try (java.io.InputStream in = getAssets().open("open_source_licenses.txt"); java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096]; int count;
            while ((count = in.read(buffer)) != -1) out.write(buffer, 0, count);
            new AppDialog.Builder(this).setTitle(getString(R.string.open_source_licenses))
                .setMessage(out.toString("UTF-8")).setPositiveButton(getString(R.string.msg_zamknij), null).show();
        } catch (java.io.IOException e) { error(getString(R.string.open_source_licenses_error)); }
    }
    private void showNotice(String message) {
        ViewGroup decor = (ViewGroup) getWindow().getDecorView();
        if (noticeView != null && noticeView.getParent() instanceof ViewGroup) ((ViewGroup) noticeView.getParent()).removeView(noticeView);
        LinearLayout notice = new LinearLayout(this); notice.setGravity(Gravity.CENTER_VERTICAL); notice.setPadding(dp(16), dp(13), dp(16), dp(13));
        notice.setBackground(outlined(themeColor(0xFF26343E), 16, AppAppearance.hud(this) ? 0xFF79342E : 0xFF586887)); notice.setElevation(dp(10));
        TextView symbol = text("✓", 16, accent); symbol.setTypeface(null, Typeface.BOLD); notice.addView(symbol);
        TextView label = text(message, 14, ink); label.setPadding(dp(12), 0, 0, 0); notice.addView(label, new LinearLayout.LayoutParams(0, -2, 1));
        FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(-1, -2, Gravity.BOTTOM); params.setMargins(dp(24), 0, dp(24), dp(96));
        decor.addView(notice, params); noticeView = notice; notice.setAlpha(0); notice.setTranslationY(dp(8)); notice.animate().alpha(1).translationY(0).setDuration(180).start();
        label.announceForAccessibility(message);
        handler.postDelayed(() -> {
            if (noticeView != notice) return;
            notice.animate().alpha(0).setDuration(180).withEndAction(() -> {
                if (notice.getParent() instanceof ViewGroup) ((ViewGroup) notice.getParent()).removeView(notice);
                if (noticeView == notice) noticeView = null;
            }).start();
        }, 2600);
    }
    private void renderAccounts() {
        if (list == null || failed) return;
        list.removeAllViews(); rows.clear();
        if (accounts.length() == 0) {
            LinearLayout empty = column(); empty.setGravity(Gravity.CENTER); empty.setPadding(dp(18), dp(12), dp(18), dp(20));
            list.addView(empty, new LinearLayout.LayoutParams(-1, -1));
            Emblem emblem = new Emblem(); empty.addView(emblem, new LinearLayout.LayoutParams(dp(220), dp(220)));
            TextView heading = text(getString(R.string.msg_spokoj_zaczyna_sie_tutaj), 23, ink); heading.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL)); heading.setGravity(Gravity.CENTER); empty.addView(heading);
            TextView detail = text(getString(R.string.msg_dodaj_swoje_pierwsze_konto_i_miej_kody), 14, muted); detail.setGravity(Gravity.CENTER); detail.setLineSpacing(dp(4), 1f); detail.setPadding(0, dp(10), 0, 0); empty.addView(detail);
            TextView note = text(getString(R.string.msg_prywatnie_lokalnie_offline), 10, accent); note.setLetterSpacing(.05f); note.setGravity(Gravity.CENTER); note.setPadding(0, dp(25), 0, 0); empty.addView(note);
            reveal(empty, 120); return;
        }
        for (int i = 0; i < accounts.length(); i++) {
            JSONObject a = accounts.optJSONObject(i); if (a == null) continue;
            final int index = i;
            boolean redTheme = AppAppearance.hud(this);
            LinearLayout card = new LinearLayout(this); card.setOrientation(redTheme ? LinearLayout.VERTICAL : LinearLayout.HORIZONTAL);
            card.setBackground(ripple(redTheme ? new android.graphics.drawable.ColorDrawable(Color.TRANSPARENT) : AppAppearance.tacticalPanel(this, false, true)));
            LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(-1, -2); cp.setMargins(0, 0, 0, dp(12)); list.addView(card, cp);
            String issuer = a.optString("issuer"), name = a.optString("name");
            String displayName = issuer.isEmpty() ? name : issuer;
            LinearLayout cardBody = card;
            if (redTheme) {
                FrameLayout header = new FrameLayout(this);
                header.setBackground(AppAppearance.accountStrip(this, true));
                TextView title = text(displayName, 18, 0xFFFFEDEC);
                title.setTypeface(Typeface.create("sans-serif-condensed", Typeface.BOLD)); title.setSingleLine(true);
                title.setEllipsize(android.text.TextUtils.TruncateAt.END); title.setGravity(Gravity.CENTER_VERTICAL);
                title.setAutoSizeTextTypeUniformWithConfiguration(12, 18, 1, android.util.TypedValue.COMPLEX_UNIT_SP);
                title.setShadowLayer(dp(2), 0, dp(1), 0xFF000000);
                FrameLayout.LayoutParams titleLayout = new FrameLayout.LayoutParams(-1, -1);
                titleLayout.setMargins(dp(38), 0, dp(65), 0); header.addView(title, titleLayout);
                card.addView(header, new LinearLayout.LayoutParams(-1, dp(32)));
                cardBody = new LinearLayout(this); cardBody.setOrientation(LinearLayout.HORIZONTAL);
                cardBody.setBackground(AppAppearance.accountBody(this));
                card.addView(cardBody, new LinearLayout.LayoutParams(-1, -2));
            }
            if (accounts.length() > 1) {
                ImageView handle = new ImageView(this); handle.setImageResource(R.drawable.ic_drag_handle); handle.setColorFilter(accent);
                handle.setContentDescription(getString(R.string.drag_account_handle, displayName));
                handle.setScaleType(ImageView.ScaleType.CENTER); handle.setFocusable(true);
                cardBody.addView(handle, new LinearLayout.LayoutParams(dp(36), -1));
                reorderController.bind(handle, card, index, a, accounts.length());
            }
            LinearLayout cardContent = column(); cardContent.setPadding(dp(accounts.length() > 1 ? 6 : 20), dp(redTheme ? 3 : 18), dp(20), dp(redTheme ? 8 : 18));
            cardBody.addView(cardContent, new LinearLayout.LayoutParams(0, -2, 1));
            LinearLayout names = column(); cardContent.addView(names);
            if (!redTheme) {
                TextView label = text(displayName, 16, ink); label.setTypeface(Typeface.create("sans-serif-condensed", Typeface.BOLD)); label.setMaxLines(1); label.setEllipsize(android.text.TextUtils.TruncateAt.END); names.addView(label);
            }
            if (!issuer.isEmpty() && !name.isEmpty()) { TextView sub = text(name, 13, muted); sub.setMaxLines(1); sub.setEllipsize(android.text.TextUtils.TruncateAt.END); sub.setPadding(0, dp(3), 0, 0); names.addView(sub); }
            CodeRow row = new CodeRow(); row.account = a;
            row.code = text("", 32, accent);
            row.code.setTypeface(Typeface.create("monospace", Typeface.BOLD)); row.code.setLetterSpacing(.12f);
            row.code.setSingleLine(true); row.code.setAutoSizeTextTypeUniformWithConfiguration(20, 32, 1, android.util.TypedValue.COMPLEX_UNIT_SP);
            row.code.setPadding(0, dp(7), 0, dp(12)); cardContent.addView(row.code);
            row.progress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
            row.progress.setProgressDrawable(AppAppearance.tacticalProgress(this)); cardContent.addView(row.progress, new LinearLayout.LayoutParams(-1, dp(5)));
            row.hint = text("", 12, redTheme ? 0xFFFFF0ED : muted); row.hint.setGravity("hotp".equals(a.optString("type")) ? Gravity.START : Gravity.END); row.hint.setFontFeatureSettings("tnum");
            if (!redTheme) { row.hint.setPadding(0, dp(10), 0, 0); cardContent.addView(row.hint); }
            rows.add(row);
            if ("hotp".equals(a.optString("type"))) {
                row.progress.setVisibility(View.GONE);
                Button next = new Button(this); next.setText(getString(R.string.msg_nastepny_kod_hotp)); next.setAllCaps(false); next.setTextColor(accent); next.setTextSize(16);
                next.setBackground(ripple(AppAppearance.tacticalPanel(this, false, false)));
                LinearLayout.LayoutParams nextParams = new LinearLayout.LayoutParams(-1, dp(48)); nextParams.setMargins(0, dp(12), 0, 0); cardContent.addView(next, nextParams);
                next.setOnClickListener(v -> new AppDialog.Builder(this).setTitle(getString(R.string.msg_przejsc_do_nastepnego_kodu))
                    .setMessage(getString(R.string.msg_licznik_hotp_zostanie_zwiekszony_zrob_to_po))
                    .setNegativeButton(getString(R.string.msg_anuluj), null).setPositiveButton(getString(R.string.msg_nastepny_kod), (d, w) -> advanceHotp(index)).show());
            }
            if (redTheme) {
                FrameLayout footer = new FrameLayout(this); footer.setBackground(AppAppearance.accountStrip(this, false));
                row.hint.setTypeface(Typeface.create("sans-serif-condensed", Typeface.BOLD));
                row.hint.setTextSize(13); row.hint.setShadowLayer(dp(2), 0, dp(1), 0xFF000000);
                row.hint.setPadding(dp(9), 0, dp(9), 0); row.hint.setGravity(Gravity.CENTER_VERTICAL | Gravity.END);
                GradientDrawable timerPlate = background(0xEE16090A, 3); timerPlate.setStroke(dp(1), 0xFFAE2830);
                row.hint.setBackground(timerPlate);
                FrameLayout.LayoutParams hintLayout = new FrameLayout.LayoutParams(-2, -1, Gravity.END); hintLayout.setMargins(0, dp(2), dp(12), dp(2));
                footer.addView(row.hint, hintLayout);
                card.addView(footer, new LinearLayout.LayoutParams(-1, dp(28)));
            }
            card.setOnClickListener(v -> { String copied = row.currentCode; if (!copied.matches("[0-9]+")) return; ((ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText(getString(R.string.msg_kod_weryfikacyjny), copied)); showNotice(getString(R.string.msg_skopiowano_kod)); });
            reveal(card, Math.min(i * 55L, 220L));
            card.setOnLongClickListener(v -> { new AppDialog.Builder(this).setTitle(getString(R.string.msg_usunac_konto)).setMessage(getString(R.string.msg_upewnij_sie_ze_masz_inny_sposob_logowania)).setNegativeButton(getString(R.string.msg_anuluj), null).setPositiveButton(getString(R.string.msg_usun), (d,w) -> confirmAccountRemoval(index, a)).show(); return true; });
        }
        updateCodes();
    }
    private void updateCodes() {
        long seconds = System.currentTimeMillis() / 1000;
        for (CodeRow row : rows) {
            JSONObject a = row.account;
            boolean hotp = "hotp".equals(a.optString("type"));
            int period = a.optInt("period", 30); if (period < 1) period = 30;
            String code;
            try { code = Otp.generate(a.getString("secret"), a.optString("algorithm", "SHA1"), a.optInt("digits", 6), hotp ? a.optLong("counter") : seconds / period); } catch (Exception e) { code = getString(R.string.msg_blad_kodu); }
            row.currentCode = code;
            String formatted = code.length() == 6 ? code.substring(0, 3) + " " + code.substring(3) : code.length() == 8 ? code.substring(0, 4) + " " + code.substring(4) : code;
            if (!formatted.contentEquals(row.code.getText())) row.code.setText(formatted);
            if (hotp) { row.hint.setText(getString(R.string.msg_hotp_licznik) + a.optLong("counter")); continue; }
            int remaining = period - (int) (seconds % period);
            row.progress.setMax(period); row.progress.setProgress(remaining, true);
            row.hint.setText(getString(R.string.new_code_countdown, String.format(Locale.ROOT, "%02d", remaining)));
        }
    }
    private void reorderAccounts(int from, int to, JSONObject account) {
        if (!vault.isUnlocked() || list == null || from < 0 || to < 0 || from >= accounts.length() || to >= accounts.length()
                || accounts.optJSONObject(from) != account || from == to) return;
        try {
            JSONArray copy = new JSONArray(accounts.toString());
            java.util.ArrayList<JSONObject> ordered = new java.util.ArrayList<>();
            for (int i = 0; i < copy.length(); i++) ordered.add(copy.getJSONObject(i));
            ordered.add(to, ordered.remove(from));
            JSONArray updated = new JSONArray();
            for (JSONObject item : ordered) updated.put(item);
            vault.save(updated); accounts = updated; renderAccounts();
            list.announceForAccessibility(getString(R.string.account_order_updated));
        } catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_zapisac_zmian)); }
    }
    private void advanceHotp(int index) {
        try {
            JSONArray updated = new JSONArray(accounts.toString()); JSONObject account = updated.getJSONObject(index);
            long counter = account.getLong("counter");
            if (counter == Long.MAX_VALUE) { error(getString(R.string.msg_osiagnieto_maksymalny_licznik_hotp)); return; }
            account.put("counter", counter + 1); vault.save(updated); accounts = updated; renderAccounts();
        } catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_zapisac_nastepnego_licznika_hotp)); }
    }
    private void confirmAccountRemoval(int index, JSONObject account) {
        Runnable remove = () -> removeAccount(index, account);
        if (!vault.hasPassword()) { remove.run(); return; }
        CredentialInput input = credentialInput(true);
        LinearLayout fields = column(); fields.addView(input);
        boolean fingerprint = vault.hasBiometric() && android.os.Build.VERSION.SDK_INT >= 28;
        AppDialog.Builder builder = new AppDialog.Builder(this).setTitle(getString(R.string.confirm_account_removal))
            .setMessage(getString(fingerprint ? R.string.confirm_removal_identity_generic : R.string.confirm_removal_credential)).setView(fields)
            .setNegativeButton(getString(R.string.msg_anuluj), null).setPositiveButton(getString(R.string.msg_potwierdz), null);
        if (fingerprint) builder.setNeutralButton(getString(R.string.msg_odcisk_palca), null);
        AlertDialog dialog = builder.create();
        Runnable requestFingerprint = () -> {
            if (!dialog.isShowing() || !vault.hasBiometric() || !vault.isUnlocked()) return;
            AppDialog.hideKeyboard(input);
            authorizeSensitive(getString(R.string.confirm_account_removal), () -> {
                if (dialog.isShowing()) { dialog.dismiss(); remove.run(); }
            });
        };
        dialog.setOnShowListener(ignored -> {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(button -> {
                char[] value = input.value();
                try {
                    vault.verifyPassword(value);
                    loginLockout.success(false);
                    if (!vault.isUnlocked()) return;
                    dialog.dismiss(); remove.run();
                } catch (Vault.InvalidPasswordException e) { passwordFailure(input); }
                catch (Exception e) { input.setError(getString(R.string.credential_incorrect_or_unavailable)); }
                finally { java.util.Arrays.fill(value, '\0'); }
            });
            if (fingerprint) dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(button -> requestFingerprint.run());
        });
        dialog.show();
        if (fingerprint) handler.post(() -> { if (resumed) requestFingerprint.run(); });
    }
    private void removeAccount(int index, JSONObject account) {
        if (!vault.isUnlocked() || accounts.optJSONObject(index) != account) {
            error(getString(R.string.removal_account_changed)); return;
        }
        try { JSONArray updated = new JSONArray(accounts.toString()); updated.remove(index); vault.save(updated); accounts = updated; renderAccounts(); }
        catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_zapisac_zmian)); }
    }
    private void addOptions() {
        if (accounts.length() == 0 && !vault.hasPassword()) {
            new AppDialog.Builder(this).setTitle(getString(R.string.msg_zabezpiecz_swoje_kody))
                .setMessage(getString(R.string.msg_dane_kont_sa_szyfrowane_na_urzadzeniu_ale))
                .setPositiveButton(getString(R.string.msg_zabezpieczenie_dostepu), (d, w) -> chooseCredentialSetup(this::showAddOptions))
                .setNeutralButton(getString(R.string.msg_kontynuuj_bez_hasla), (d, w) -> showAddOptions())
                .setNegativeButton(getString(R.string.msg_anuluj), null).show();
            return;
        }
        showAddOptions();
    }
    private void showAddOptions() {
        handler.removeCallbacks(tick);
        AlertDialog dialog = new AppDialog.Builder(this).setTitle(getString(R.string.msg_dodaj_konto_2)).setItems(new String[]{getString(R.string.msg_wpisz_klucz_konfiguracji), getString(R.string.msg_zeskanuj_kod_qr)}, (d, which) -> { if (which == 0) manual(); else scan(); }).setNegativeButton(getString(R.string.msg_anuluj), null).create();
        dialog.setOnDismissListener(d -> { handler.removeCallbacks(tick); if (resumed) handler.post(tick); });
        dialog.show();
    }
    private void scan() {
        new IntentIntegrator(this)
            .setCaptureActivity(ScannerActivity.class)
            .setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
            .setPrompt(getString(R.string.msg_umiesc_kod_qr_w_kadrze))
            .setBeepEnabled(false)
            .setBarcodeImageEnabled(false)
            .initiateScan();
    }
    @Override protected void onActivityResult(int request, int result, Intent data) {
        if (backupFlow.onResult(request, result, data)) return;
        IntentResult scanResult = IntentIntegrator.parseActivityResult(request, result, data);
        if (scanResult != null) {
            if (scanResult.getContents() != null) {
                if (!vault.isUnlocked()) pendingQr = scanResult.getContents();
                else handleQr(scanResult.getContents());
            }
            return;
        }
        super.onActivityResult(request, result, data);
    }
    private void handleQr(String value) {
        try { confirmAccount(fromUri(value), value); }
        catch (Exception e) { error(getString(R.string.msg_nieprawidlowy_lub_nieobslugiwany_kod_qr) + errorMessage(e)); }
    }
    private JSONObject fromUri(String value) throws Exception {
        if (value == null) throw new IllegalArgumentException(getString(R.string.msg_brak_danych));
        Uri uri = Uri.parse(value);
        if (!"otpauth".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) throw new IllegalArgumentException(getString(R.string.msg_nieprawidlowy_kod_otpauth));
        String type = uri.getHost().toLowerCase(Locale.ROOT);
        if (!"totp".equals(type) && !"hotp".equals(type)) throw new IllegalArgumentException(getString(R.string.msg_obslugiwane_sa_totp_i_hotp));
        String path = uri.getPath();
        String label = path == null || path.length() < 2 ? "" : path.substring(1).trim();
        String issuer = uri.getQueryParameter("issuer");
        issuer = issuer == null ? "" : issuer.trim();
        String name = label;
        int colon = label.indexOf(':');
        if (colon >= 0) {
            if (issuer.isEmpty()) issuer = label.substring(0, colon).trim();
            name = label.substring(colon + 1).trim();
        } else if (issuer.isEmpty()) {
            issuer = label; name = "";
        }
        String secret = uri.getQueryParameter("secret"); if (secret == null) throw new IllegalArgumentException(getString(R.string.msg_brak_klucza));
        String alg = uri.getQueryParameter("algorithm"); if (alg == null) alg = "SHA1"; alg = alg.toUpperCase(Locale.ROOT);
        String digitsValue = uri.getQueryParameter("digits"), periodValue = uri.getQueryParameter("period");
        int digits = digitsValue == null ? 6 : Integer.parseInt(digitsValue), period = periodValue == null ? 30 : Integer.parseInt(periodValue);
        long counter = 0;
        if ("hotp".equals(type)) {
            String counterValue = uri.getQueryParameter("counter");
            if (counterValue == null || !counterValue.matches("[0-9]+")) throw new IllegalArgumentException(getString(R.string.msg_kod_hotp_wymaga_licznika));
            try { counter = Long.parseLong(counterValue); } catch (NumberFormatException e) { throw new IllegalArgumentException(getString(R.string.msg_nieprawidlowy_licznik_hotp)); }
        }
        return account(name, issuer == null ? "" : issuer, secret, alg, digits, period, type, counter);
    }
    private JSONObject account(String name, String issuer, String secret, String alg, int digits, int period, String type, long counter) throws Exception {
        name = name.trim(); issuer = issuer.trim(); secret = secret.trim();
        if (issuer.isEmpty()) throw new IllegalArgumentException(getString(R.string.service_required));
        if (secret.isEmpty()) throw new IllegalArgumentException(getString(R.string.setup_key_required));
        if (period < 1 || period > 86400) throw new IllegalArgumentException(getString(R.string.msg_nieprawidlowy_okres));
        if (!"totp".equals(type) && !"hotp".equals(type)) throw new IllegalArgumentException(getString(R.string.msg_nieprawidlowy_typ_kodu));
        if (counter < 0) throw new IllegalArgumentException(getString(R.string.msg_nieprawidlowy_licznik_hotp));
        Otp.generate(secret, alg, digits, 0);
        JSONObject a = new JSONObject(); a.put("name", name); a.put("issuer", issuer); a.put("secret", secret); a.put("algorithm", alg); a.put("digits", digits); a.put("period", period); a.put("type", type); if ("hotp".equals(type)) a.put("counter", counter); return a;
    }
    private void confirmAccount(JSONObject account, String qrData) {
        String name = account.optString("name");
        String description = account.optString("issuer") + (name.isEmpty() ? "" : "\n" + name);
        new AppDialog.Builder(this).setTitle(getString(R.string.msg_dodac_konto)).setMessage(description)
            .setNegativeButton(getString(R.string.msg_anuluj), null)
            .setPositiveButton(getString(R.string.msg_dodaj), (dialog, which) -> {
                if (save(account)) showQrBackup(qrData, account);
            }).show();
    }
    private boolean save(JSONObject account) {
        try {
            JSONArray updated = new JSONArray(accounts.toString()); updated.put(account);
            vault.save(updated); accounts = updated; renderAccounts(); return true;
        } catch (Exception e) { error(getString(R.string.msg_nie_udalo_sie_bezpiecznie_zapisac_konta)); return false; }
    }
    private void showQrBackup(String qrData, JSONObject account) {
        LinearLayout content = column(); content.setGravity(Gravity.CENTER_HORIZONTAL);
        String message = getString(R.string.qr_backup_message);
        if ("hotp".equals(account.optString("type"))) message += "\n\n" + getString(R.string.qr_backup_hotp);
        try {
            java.util.Map<com.google.zxing.EncodeHintType, Object> hints = new java.util.EnumMap<>(com.google.zxing.EncodeHintType.class);
            hints.put(com.google.zxing.EncodeHintType.CHARACTER_SET, "UTF-8");
            hints.put(com.google.zxing.EncodeHintType.ERROR_CORRECTION, com.google.zxing.qrcode.decoder.ErrorCorrectionLevel.M);
            hints.put(com.google.zxing.EncodeHintType.MARGIN, 4);
            com.google.zxing.common.BitMatrix matrix = new com.google.zxing.qrcode.QRCodeWriter().encode(
                qrData, com.google.zxing.BarcodeFormat.QR_CODE, 768, 768, hints);
            android.graphics.Bitmap bitmap = new com.journeyapps.barcodescanner.BarcodeEncoder().createBitmap(matrix);
            ImageView qr = new ImageView(this); qr.setImageBitmap(bitmap); qr.setAdjustViewBounds(true);
            qr.setScaleType(ImageView.ScaleType.FIT_CENTER); qr.setContentDescription(getString(R.string.qr_backup_image_description));
            int maxWidth = Math.min(dp(250), getResources().getDisplayMetrics().widthPixels - dp(100));
            content.addView(qr, new LinearLayout.LayoutParams(maxWidth, maxWidth));
        } catch (com.google.zxing.WriterException | IllegalArgumentException e) {
            message += "\n\n" + getString(R.string.qr_backup_generation_error);
        }
        TextView keyLabel = text(getString(R.string.qr_backup_key_label), 13, muted);
        keyLabel.setPadding(0, dp(16), 0, dp(6)); content.addView(keyLabel, new LinearLayout.LayoutParams(-1, -2));
        String secret = account.optString("secret");
        TextView keyValue = text(secret, 15, ink); keyValue.setTypeface(Typeface.MONOSPACE);
        keyValue.setBackground(background(themeColor(0xFF202E38), 14));
        keyValue.setPadding(dp(14), dp(12), dp(14), dp(12));
        content.addView(keyValue, new LinearLayout.LayoutParams(-1, -2));
        Button copyKey = new Button(this); copyKey.setText(getString(R.string.qr_backup_copy_key));
        LinearLayout.LayoutParams copyParams = new LinearLayout.LayoutParams(-1, dp(48)); copyParams.setMargins(0, dp(8), 0, 0);
        content.addView(copyKey, copyParams);
        copyKey.setOnClickListener(button -> {
            copySensitive(getString(R.string.qr_backup_key_label), secret);
            copyKey.setText(getString(R.string.qr_backup_key_copied));
        });
        Button copyData = new Button(this); copyData.setText(getString(R.string.qr_backup_copy));
        LinearLayout.LayoutParams dataParams = new LinearLayout.LayoutParams(-1, dp(48)); dataParams.setMargins(0, dp(8), 0, 0);
        content.addView(copyData, dataParams);
        copyData.setOnClickListener(button -> {
            copySensitive(getString(R.string.qr_backup_clip_label), qrData);
            copyData.setText(getString(R.string.qr_backup_copied));
        });
        new AppDialog.Builder(this).setTitle(getString(R.string.qr_backup_title))
            .setMessage(message).setView(content).setCancelable(false)
            .setPositiveButton(getString(R.string.qr_backup_saved), null).show();
    }
    private void copySensitive(String label, String value) {
        ClipData clip = ClipData.newPlainText(label, value);
        android.os.PersistableBundle extras = new android.os.PersistableBundle();
        extras.putBoolean("android.content.extra.IS_SENSITIVE", true); clip.getDescription().setExtras(extras);
        ((ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(clip);
    }
    private void manual() {
        LinearLayout fields = column(); fields.setPadding(0, 0, 0, 0);
        EditText issuer = new EditText(this); issuer.setHint(getString(R.string.service_label)); fields.addView(issuer);
        EditText name = new EditText(this); name.setHint(getString(R.string.msg_nazwa_konta_lub_adres_e_mail)); name.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS); fields.addView(name);
        EditText secret = new EditText(this); secret.setHint(getString(R.string.msg_klucz_konfiguracji_base32)); secret.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS); fields.addView(secret);
        TextView settingsLabel = text(getString(R.string.msg_parametry_kodu), 14, ink); settingsLabel.setPadding(0, dp(12), 0, dp(6)); fields.addView(settingsLabel);
        final String[] algorithms = {"SHA1", "SHA256", "SHA512"};
        final String[] algorithmLabels = {"SHA-1", "SHA-256", "SHA-512"};
        final String[] digitLabels = {getString(R.string.msg_6_cyfr), getString(R.string.msg_7_cyfr), getString(R.string.msg_8_cyfr)};
        final int[] selected = {0, 0, 0};
        Button type = new Button(this); type.setText(getString(R.string.msg_typ_totp_czasowy)); fields.addView(type);
        Button algorithm = new Button(this); algorithm.setText(getString(R.string.msg_algorytm_sha_1)); fields.addView(algorithm);
        algorithm.setOnClickListener(v -> { AppDialog.hideKeyboard(v); new AppDialog.Builder(this).setTitle(getString(R.string.msg_algorytm_kodu))
            .setMessage(getString(R.string.msg_wybierz_wartosc_podana_przez_usluge)).setSingleChoiceItems(algorithmLabels, selected[0], (d, which) -> {
                selected[0] = which; algorithm.setText(getString(R.string.msg_algorytm) + algorithmLabels[which]);
            }).setNegativeButton(getString(R.string.msg_anuluj), null).show(); });
        Button digits = new Button(this); digits.setText(getString(R.string.msg_dlugosc_6_cyfr)); fields.addView(digits);
        digits.setOnClickListener(v -> { AppDialog.hideKeyboard(v); new AppDialog.Builder(this).setTitle(getString(R.string.msg_dlugosc_kodu))
            .setSingleChoiceItems(digitLabels, selected[1], (d, which) -> { selected[1] = which; digits.setText(getString(R.string.msg_dlugosc) + digitLabels[which]); })
            .setNegativeButton(getString(R.string.msg_anuluj), null).show(); });
        for (Button choice : new Button[]{type, algorithm, digits}) {
            LinearLayout.LayoutParams choiceParams = (LinearLayout.LayoutParams) choice.getLayoutParams(); choiceParams.bottomMargin = dp(8); choice.setLayoutParams(choiceParams);
        }
        TextView valueLabel = text(getString(R.string.msg_okres_w_sekundach), 13, muted); valueLabel.setPadding(0, dp(4), 0, dp(4)); fields.addView(valueLabel);
        EditText period = new EditText(this); period.setHint(getString(R.string.msg_okres_w_sekundach)); period.setInputType(InputType.TYPE_CLASS_NUMBER); period.setSingleLine(true); period.setText("30"); fields.addView(period);
        EditText counter = new EditText(this); counter.setHint(getString(R.string.msg_licznik_poczatkowy_hotp)); counter.setInputType(InputType.TYPE_CLASS_NUMBER); counter.setSingleLine(true); counter.setText("0"); counter.setVisibility(View.GONE); fields.addView(counter);
        type.setOnClickListener(v -> { AppDialog.hideKeyboard(v); new AppDialog.Builder(this).setTitle(getString(R.string.msg_typ_kodu))
            .setSingleChoiceItems(new String[]{getString(R.string.msg_totp_kod_czasowy), getString(R.string.msg_hotp_kod_z_licznikiem)}, selected[2], (d, which) -> {
                selected[2] = which; type.setText(which == 0 ? getString(R.string.msg_typ_totp_czasowy) : getString(R.string.msg_typ_hotp_licznik)); valueLabel.setText(which == 0 ? getString(R.string.msg_okres_w_sekundach) : getString(R.string.msg_licznik_poczatkowy_hotp));
                period.setVisibility(which == 0 ? View.VISIBLE : View.GONE); counter.setVisibility(which == 1 ? View.VISIBLE : View.GONE);
            }).setNegativeButton(getString(R.string.msg_anuluj), null).show(); });
        TextView note = text(getString(R.string.msg_ustaw_parametry_zgodnie_z_danymi_uslugi_domyslnie), 13, muted); note.setPadding(0, dp(8), 0, 0); fields.addView(note);
        AlertDialog dialog = new AppDialog.Builder(this).setTitle(getString(R.string.msg_wpisz_klucz_konfiguracji)).setView(fields).setNegativeButton(getString(R.string.msg_anuluj), null).setPositiveButton(getString(R.string.msg_dodaj), null).create();
        dialog.setOnShowListener(v -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(button -> {
            if (issuer.getText().toString().trim().isEmpty()) { AppDialog.fieldError(issuer, getString(R.string.service_required)); return; }
            if (secret.getText().toString().trim().isEmpty()) { AppDialog.fieldError(secret, getString(R.string.setup_key_required)); return; }
            try {
                byte[] decoded = Otp.decodeBase32(secret.getText().toString().trim());
                java.util.Arrays.fill(decoded, (byte) 0);
            } catch (LocalizedException e) { AppDialog.fieldError(secret, errorMessage(e)); return; }
            int seconds;
            try { seconds = selected[2] == 0 ? Integer.parseInt(period.getText().toString()) : 30; }
            catch (NumberFormatException e) { AppDialog.fieldError(period, getString(R.string.msg_podaj_okres_od_1_do_86400_sekund)); return; }
            if (seconds < 1 || seconds > 86400) { AppDialog.fieldError(period, getString(R.string.msg_podaj_okres_od_1_do_86400_sekund)); return; }
            long initialCounter = 0;
            if (selected[2] == 1) {
                try { initialCounter = Long.parseLong(counter.getText().toString()); if (initialCounter < 0) throw new NumberFormatException(); }
                catch (NumberFormatException e) { AppDialog.fieldError(counter, getString(R.string.msg_podaj_nieujemny_licznik_hotp)); return; }
            }
            try {
                JSONObject a = account(name.getText().toString(), issuer.getText().toString(), secret.getText().toString(), algorithms[selected[0]], 6 + selected[1], seconds, selected[2] == 0 ? "totp" : "hotp", initialCounter);
                if (save(a)) dialog.dismiss();
            } catch (Exception e) { AppDialog.fieldError(secret, errorMessage(e)); }
        })); dialog.show();
    }
    private String errorMessage(Exception e) {
        if (e instanceof LocalizedException) return getString(((LocalizedException) e).messageId);
        if (e instanceof NumberFormatException) return getString(R.string.error_invalid_number);
        return e.getMessage() == null ? getString(R.string.msg_unexpected_error) : e.getMessage();
    }
    private void error(String message) { new AppDialog.Builder(this).setTitle(getString(R.string.msg_uwaga)).setMessage(message).setPositiveButton("OK", null).show(); }
}
