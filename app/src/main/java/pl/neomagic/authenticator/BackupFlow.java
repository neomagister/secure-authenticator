/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Locale;

/** Password-protected portable backups, opened only through a user-selected document URI. */
final class BackupFlow {
    static final int REQUEST_EXPORT = 22010, REQUEST_IMPORT = 22011;
    interface Host {
        boolean canOperate();
        byte[] exportAccounts();
        boolean importAccounts(byte[] data);
        void importFinished();
    }
    private final Activity activity;
    private final Host host;
    private final Handler main = new Handler(Looper.getMainLooper());
    private Uri pending;
    private int pickerRequest;
    private boolean pendingExport;
    private AlertDialog prompt, progress;
    private volatile int generation;
    BackupFlow(Activity activity, Host host) { this.activity = activity; this.host = host; }
    void choose(boolean export) {
        if (!host.canOperate() || pickerRequest != 0) return;
        Intent intent = new Intent(export ? Intent.ACTION_CREATE_DOCUMENT : Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE); intent.setType(export ? "application/octet-stream" : "*/*");
        if (export) intent.putExtra(Intent.EXTRA_TITLE, "Secure-Authenticator-" + new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT).format(new Date()) + ".sauth");
        pickerRequest = export ? REQUEST_EXPORT : REQUEST_IMPORT;
        try { activity.startActivityForResult(intent, pickerRequest); }
        catch (ActivityNotFoundException | SecurityException e) {
            pickerRequest = 0;
            message(R.string.backup_file_picker_unavailable);
        }
    }
    static boolean isDocument(Uri uri) {
        return uri != null && "content".equals(uri.getScheme()) && uri.getAuthority() != null
            && !uri.getAuthority().trim().isEmpty();
    }
    boolean onResult(int request, int result, Intent data) {
        if (request != REQUEST_EXPORT && request != REQUEST_IMPORT) return false;
        if (pickerRequest != request) return true;
        pickerRequest = 0;
        if (result != Activity.RESULT_OK) return true;
        Uri uri = data == null ? null : data.getData();
        if (!isDocument(uri)) { message(R.string.backup_invalid_document); return true; }
        pending = uri;
        pendingExport = request == REQUEST_EXPORT;
        resume();
        return true;
    }
    void cancel() {
        pickerRequest = 0;
        pending = null;
        pause();
    }
    void resume() {
        if (pending == null || !host.canOperate() || activity.isFinishing()) return;
        Uri uri = pending; boolean export = pendingExport; pending = null; requestPassword(uri, export);
    }
    void pause() {
        ++generation;
        if (prompt != null) { AlertDialog current = prompt; prompt = null; current.dismiss(); }
        if (progress != null) { AlertDialog current = progress; progress = null; current.dismiss(); }
    }
    private void requestPassword(Uri uri, boolean export) {
        if (!host.canOperate()) { pending = uri; pendingExport = export; return; }
        LinearLayout fields = new LinearLayout(activity); fields.setOrientation(LinearLayout.VERTICAL);
        EditText password = passwordField(export ? R.string.backup_new_password : R.string.backup_password); fields.addView(password);
        EditText repeat = export ? passwordField(R.string.backup_repeat_password) : null; if (repeat != null) fields.addView(repeat);
        TextView note = new TextView(activity); note.setTextSize(13); note.setTextColor(0xFF97ABBA); note.setText(export ? R.string.backup_password_rule : R.string.backup_import_hint); fields.addView(note);
        prompt = new AppDialog.Builder(activity).setTitle(activity.getString(export ? R.string.backup_export : R.string.backup_import))
            .setView(fields).setNegativeButton(activity.getString(R.string.msg_anuluj),null).setPositiveButton(activity.getString(export ? R.string.msg_zapisz : R.string.backup_import),null).create();
        AlertDialog current = prompt;
        current.setOnDismissListener(d -> { password.getText().clear(); if (repeat != null) repeat.getText().clear(); if (prompt == current) prompt = null; });
        current.setOnShowListener(d -> current.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            if (export && !PasswordPolicy.valid(password.getText())) { AppDialog.fieldError(password,activity.getString(R.string.backup_password_invalid)); return; }
            if (password.length() == 0) { AppDialog.fieldError(password,activity.getString(R.string.backup_password_required)); return; }
            if (current != prompt || !current.isShowing()) return;
            if (repeat != null && !android.text.TextUtils.equals(password.getText(), repeat.getText())) { AppDialog.fieldError(repeat,activity.getString(R.string.credential_no_match)); return; }
            char[] secret = CredentialInput.read(password);
            current.dismiss();
            if (!host.canOperate()) { Arrays.fill(secret,'\0'); return; }
            if (export) export(uri,secret); else importFile(uri,secret);
        }));
        current.show();
    }
    private EditText passwordField(int hint) {
        EditText input = new EditText(activity); input.setSingleLine(true); input.setHint(hint); input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        input.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO);
        input.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(1024)}); return input;
    }
    private int beginProgress() {
        int request = ++generation;
        progress = new AppDialog.Builder(activity).setTitle(activity.getString(R.string.backup_title)).setMessage(activity.getString(R.string.backup_working))
            .setCancelable(false).setNegativeButton(activity.getString(R.string.msg_anuluj),(d,w)->{ ++generation; progress=null; }).create();
        progress.show(); return request;
    }
    private void dismissProgress() { if (progress != null) { AlertDialog old=progress; progress=null; old.dismiss(); } }
    private void export(Uri uri, char[] secret) {
        byte[] data = host.exportAccounts();
        if (data == null || data.length > EncryptedBackup.MAX_PLAINTEXT) { Arrays.fill(secret,'\0'); if(data!=null) Arrays.fill(data,(byte)0); message(R.string.backup_too_large); return; }
        int request=beginProgress();
        new Thread(() -> {
            byte[] encrypted = null; boolean success = false;
            try {
                try { encrypted=EncryptedBackup.encrypt(data,secret); }
                finally { Arrays.fill(secret,'\0'); Arrays.fill(data,(byte)0); }
                if (generation == request) {
                    try (OutputStream out=activity.getContentResolver().openOutputStream(uri,"wt")) {
                        if (generation != request) return;
                        if (out == null) throw new java.io.IOException();
                        out.write(encrypted); out.flush();
                    }
                    success=true;
                }
            } catch (Exception ignored) { }
            finally { if(encrypted!=null) Arrays.fill(encrypted,(byte)0); }
            final boolean completed=success;
            main.post(() -> { if (generation != request) return; dismissProgress(); message(completed ? R.string.backup_export_success : R.string.backup_export_failed); });
        },"backup-export").start();
    }
    private void importFile(Uri uri, char[] secret) {
        int request=beginProgress();
        new Thread(() -> {
            byte[] encrypted = null, plain = null;
            try {
                try (InputStream in=activity.getContentResolver().openInputStream(uri)) {
                    if (in == null) throw new java.io.IOException();
                    ByteArrayOutputStream out=new ByteArrayOutputStream(); byte[] buffer=new byte[8192]; int count;
                    while ((count=in.read(buffer))!=-1) {
                        if (generation != request) return;
                        if (count == 0 || out.size()+count>EncryptedBackup.MAX_FILE_BYTES) throw new java.io.IOException();
                        out.write(buffer,0,count);
                    }
                    encrypted=out.toByteArray();
                }
                if (generation != request) return;
                plain=EncryptedBackup.decrypt(encrypted,secret);
                final byte[] result=plain; plain=null;
                main.post(() -> {
                    try { if (generation != request || !host.canOperate()) return; dismissProgress();
                        if (host.importAccounts(result)) host.importFinished(); else message(R.string.backup_import_invalid_accounts);
                    } finally { Arrays.fill(result,(byte)0); }
                });
            } catch (Exception e) {
                main.post(() -> { if (generation != request) return; dismissProgress();
                    new AppDialog.Builder(activity).setTitle(activity.getString(R.string.backup_import)).setMessage(activity.getString(R.string.backup_import_failed))
                        .setNegativeButton(activity.getString(R.string.msg_anuluj),null).setPositiveButton(activity.getString(R.string.backup_retry),(d,w)->requestPassword(uri,false)).show(); });
            } finally { Arrays.fill(secret,'\0'); if(encrypted!=null) Arrays.fill(encrypted,(byte)0); if(plain!=null) Arrays.fill(plain,(byte)0); }
        },"backup-import").start();
    }
    private void message(int resource) { if (!activity.isFinishing()) new AppDialog.Builder(activity).setTitle(activity.getString(R.string.backup_title)).setMessage(activity.getString(resource)).setPositiveButton("OK",null).show(); }
}
