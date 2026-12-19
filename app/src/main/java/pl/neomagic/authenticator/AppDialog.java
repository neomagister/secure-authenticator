/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Bundle;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Application-styled dialog that retains Android's focus, keyboard and accessibility behavior. */
final class AppDialog extends AlertDialog {
    private static final java.util.List<java.lang.ref.WeakReference<AppDialog>> OPEN_DIALOGS = new java.util.ArrayList<>();
    private final int TEXT, MUTED, ACCENT;
    private final Context context;
    private final LinearLayout panel, body, buttons, header;
    private final TextView titleView, messageView;
    private Button positive, negative, neutral;

    private AppDialog(Context context) {
        super(context); this.context = context;
        TEXT = color(0xFFE1EBF4); MUTED = color(0xFF97ABBA); ACCENT = AppAppearance.hud(context) ? color(0xFF95BEDA) : 0xFF55C6FF;
        panel = column(); panel.setPadding(dp(22), dp(22), dp(22), dp(20));
        panel.setBackground(AppAppearance.tacticalPanel(context, false, true));
        header = BrandHeader.create(context); panel.addView(header);
        titleView = text("", 23, TEXT); titleView.setTypeface(Typeface.create("sans-serif-condensed", Typeface.BOLD));
        titleView.setTextColor(ACCENT);
        LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(-1, -2); tp.setMargins(0, dp(20), 0, dp(8)); panel.addView(titleView, tp);
        ScrollView scroll = new ScrollView(context); scroll.setFillViewport(false); scroll.setVerticalScrollBarEnabled(false);
        body = column(); scroll.addView(body); panel.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        messageView = text("", 14, MUTED); messageView.setLineSpacing(dp(3), 1f); messageView.setVisibility(View.GONE); body.addView(messageView);
        buttons = column(); LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(-1, -2); bp.setMargins(0, dp(18), 0, 0); panel.addView(buttons, bp);
    }
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state); setContentView(panel);
        if (getWindow() != null) {
            getWindow().setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_ALT_FOCUSABLE_IM);
            getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE | WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);
            secureWindow(getWindow());
            WindowManager.LayoutParams a = getWindow().getAttributes(); a.dimAmount = .72f; getWindow().setAttributes(a);
        }
    }
    static void secureWindow(android.view.Window window) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        window.getDecorView().setFilterTouchesWhenObscured(true);
        if (android.os.Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true);
    }
    @Override public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) SensitiveClipboard.clearIfExpired(context);
    }
    private static boolean hasVisibleEditor(View view) {
        if (view.getVisibility() != View.VISIBLE) return false;
        if (view instanceof EditText && view.isEnabled()) return true;
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int i = 0; i < group.getChildCount(); i++) if (hasVisibleEditor(group.getChildAt(i))) return true;
        }
        return false;
    }
    static void hideKeyboard(View view) {
        if (view == null || view.getWindowToken() == null) return;
        InputMethodManager input = (InputMethodManager) view.getContext().getSystemService(Context.INPUT_METHOD_SERVICE);
        if (input != null) input.hideSoftInputFromWindow(view.getWindowToken(), 0);
    }
    @Override public void show() {
        if (!hasVisibleEditor(panel) && context instanceof Activity) {
            Activity activity = (Activity) context;
            hideKeyboard(activity.getWindow().getDecorView());
        }
        super.show();
        OPEN_DIALOGS.removeIf(reference -> { AppDialog dialog = reference.get(); return dialog == null || !dialog.isShowing(); });
        OPEN_DIALOGS.add(new java.lang.ref.WeakReference<>(this));
        if (getWindow() != null) {
            android.util.DisplayMetrics m = context.getResources().getDisplayMetrics();
            int width = Math.min(m.widthPixels - dp(36), dp(440));
            getWindow().setLayout(width, WindowManager.LayoutParams.WRAP_CONTENT);
        }
    }
    private void recordInteraction() {
        if (context instanceof Activity) ((Activity) context).onUserInteraction();
    }
    @Override public boolean dispatchTouchEvent(MotionEvent event) {
        if ((event.getFlags() & MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0) return true;
        if (event.getActionMasked() == MotionEvent.ACTION_DOWN) recordInteraction();
        if (!isShowing()) return true;
        return super.dispatchTouchEvent(event);
    }
    @Override public boolean dispatchKeyEvent(KeyEvent event) {
        if (event.getAction() == KeyEvent.ACTION_DOWN) recordInteraction();
        if (!isShowing()) return true;
        return super.dispatchKeyEvent(event);
    }
    static void dismissAll(Activity activity) {
        java.util.List<AppDialog> open = new java.util.ArrayList<>();
        for (java.lang.ref.WeakReference<AppDialog> reference : OPEN_DIALOGS) {
            AppDialog dialog = reference.get();
            if (dialog != null && dialog.context == activity && dialog.isShowing()) open.add(dialog);
        }
        for (AppDialog dialog : open) dialog.dismiss();
    }
    @Override public void dismiss() {
        OPEN_DIALOGS.removeIf(reference -> reference.get() == null || reference.get() == this);
        if (isShowing() && hasVisibleEditor(panel)) hideKeyboard(panel);
        super.dismiss();
    }
    @Override public void setTitle(CharSequence title) { titleView.setText(title); }
    @Override public void setMessage(CharSequence message) {
        messageView.setText(message); messageView.setVisibility(message == null || message.length() == 0 ? View.GONE : View.VISIBLE);
    }
    @Override public Button getButton(int which) { return which == BUTTON_POSITIVE ? positive : which == BUTTON_NEGATIVE ? negative : neutral; }
    private int color(int value) { return AppAppearance.color(context, value); }
    private int dp(float n) { return (int) (n * context.getResources().getDisplayMetrics().density + .5f); }
    private LinearLayout column() { LinearLayout l = new LinearLayout(context); l.setOrientation(LinearLayout.VERTICAL); return l; }
    private TextView text(CharSequence s, int size, int color) { TextView t = new TextView(context); t.setText(s); t.setTextSize(size); t.setTextColor(color); return t; }
    private GradientDrawable shape(int color, int radius, int border) {
        GradientDrawable d = new GradientDrawable(); d.setColor(color); d.setCornerRadius(dp(radius)); if (border != 0) d.setStroke(dp(1), border); return d;
    }
    private android.graphics.drawable.Drawable ripple(int color, int border, int radius) {
        return new RippleDrawable(ColorStateList.valueOf(AppAppearance.hud(context) ? 0x55FF3333 : 0x4089BBFF), AppAppearance.tacticalPanel(context, false, false), null);
    }
    private Button button(CharSequence label, boolean primary) {
        Button b = new Button(context); b.setText(label); b.setAllCaps(false); b.setTextSize(17); b.setTypeface(null, Typeface.BOLD);
        b.setTextColor(TEXT); b.setTypeface(Typeface.create("sans-serif-condensed", Typeface.BOLD)); b.setLetterSpacing(.04f);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(AppAppearance.hud(context) ? 0x55FF7777 : 0x5589CCFF), AppAppearance.tacticalPanel(context, primary, false), null));
        b.setMinHeight(0); b.setMinimumHeight(0); b.setPadding(dp(12), 0, dp(12), 0); return b;
    }
    private void addButton(int type, CharSequence label, DialogInterface.OnClickListener action) {
        if (label == null) return;
        Button b = button(label, type == BUTTON_POSITIVE);
        if (type == BUTTON_POSITIVE) positive = b; else if (type == BUTTON_NEGATIVE) negative = b; else neutral = b;
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, dp(48)); p.setMargins(0, dp(8), 0, 0); buttons.addView(b, p);
        b.setOnClickListener(v -> { if (!isShowing()) return; if (action != null) action.onClick(this, type); dismiss(); });
    }
    private void addCustom(View view) {
        if (view == null) return;
        styleInputs(view);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, -2); p.setMargins(0, dp(12), 0, 0); body.addView(view, p);
    }
    private void styleInputs(View view) {
        if (view instanceof EditText) {
            EditText e = (EditText) view; e.setTextColor(TEXT); e.setHintTextColor(color(0xFF91A7B5)); e.setTextSize(15);
            e.setSaveEnabled(false);
            e.setFilterTouchesWhenObscured(true);
            e.setImeOptions(e.getImeOptions() | android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
            e.setBackground(shape(color(0xFF111B22), 14, color(0xFF506774))); e.setPadding(dp(14), dp(13), dp(14), dp(13)); e.setMinHeight(dp(52));
            e.addTextChangedListener(new android.text.TextWatcher() {
                @Override public void beforeTextChanged(CharSequence text, int start, int count, int after) { }
                @Override public void onTextChanged(CharSequence text, int start, int before, int count) { if (isShowing()) recordInteraction(); }
                @Override public void afterTextChanged(android.text.Editable text) { }
            });
            if (e.getLayoutParams() instanceof ViewGroup.MarginLayoutParams) {
                ViewGroup.MarginLayoutParams p = (ViewGroup.MarginLayoutParams) e.getLayoutParams(); p.bottomMargin = dp(10); e.setLayoutParams(p);
            }
        } else if (view instanceof android.widget.RadioButton) {
            android.widget.RadioButton radio = (android.widget.RadioButton) view;
            radio.setTextColor(TEXT); radio.setTextSize(15); radio.setButtonTintList(ColorStateList.valueOf(ACCENT));
            android.graphics.drawable.Drawable indicator = radio.getButtonDrawable();
            if (indicator != null) radio.setButtonDrawable(new android.graphics.drawable.InsetDrawable(indicator, dp(14), 0, 0, 0));
            radio.setPadding(dp(14), dp(12), dp(14), dp(12)); radio.setMinHeight(dp(52));
            radio.setBackground(ripple(color(0xFF26343E), color(0xFF465C6A), 14));
            if (radio.getLayoutParams() instanceof ViewGroup.MarginLayoutParams) {
                ViewGroup.MarginLayoutParams p = (ViewGroup.MarginLayoutParams) radio.getLayoutParams(); p.bottomMargin = dp(8); radio.setLayoutParams(p);
            }
        } else if (view instanceof Button) {
            Button b = (Button) view; b.setAllCaps(false); b.setTextColor(ACCENT); b.setTextSize(16); b.setBackground(ripple(color(0xFF26343E), color(0xFF465C6A), 14));
        } else if (view instanceof ViewGroup) {
            ViewGroup g = (ViewGroup) view; for (int i = 0; i < g.getChildCount(); i++) styleInputs(g.getChildAt(i));
        }
    }
    static void fieldError(EditText field, String message) {
        if (!(field.getParent() instanceof LinearLayout)) return;
        LinearLayout parent = (LinearLayout) field.getParent();
        String tag = "error-" + System.identityHashCode(field);
        View old = parent.findViewWithTag(tag); if (old != null) parent.removeView(old);
        TextView error = new TextView(field.getContext()); error.setTag(tag); error.setText(message);
        error.setTextSize(13); error.setTextColor(0xFFFFB8C4);
        float density = field.getResources().getDisplayMetrics().density;
        error.setPadding((int) (4 * density), 0, (int) (4 * density), (int) (10 * density));
        parent.addView(error, parent.indexOfChild(field) + 1); field.requestFocus(); error.announceForAccessibility(message);
        field.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence text, int start, int count, int after) { }
            @Override public void onTextChanged(CharSequence text, int start, int before, int count) {
                if (error.getParent() == parent) parent.removeView(error); field.removeTextChangedListener(this);
            }
            @Override public void afterTextChanged(android.text.Editable text) { }
        });
    }
    private void addItems(CharSequence[] items, int[] icons, DialogInterface.OnClickListener listener, boolean compact, boolean keepOpen) {
        for (int i = 0; i < items.length; i++) {
            final int index = i;
            LinearLayout row = new LinearLayout(context); row.setGravity(Gravity.CENTER_VERTICAL); row.setPadding(dp(15), dp(compact ? 7 : 13), dp(15), dp(compact ? 7 : 13));
            row.setBackground(ripple(color(0xFF26343E), color(0xFF455B67), 16)); row.setClickable(true); row.setFocusable(true);
            if (icons != null && i < icons.length && icons[i] != 0) {
                ImageView icon = new ImageView(context); icon.setImageResource(icons[i]); if (icons[i] != R.drawable.flag_pl && icons[i] != R.drawable.flag_gb) icon.setColorFilter(ACCENT); icon.setContentDescription(null);
                icon.setPadding(dp(compact ? 6 : 8), dp(compact ? 6 : 8), dp(compact ? 6 : 8), dp(compact ? 6 : 8)); icon.setBackground(shape(color(0xFF344954), 11, 0));
                row.addView(icon, new LinearLayout.LayoutParams(dp(compact ? 32 : 40), dp(compact ? 32 : 40)));
            }
            TextView label = text(items[i], 15, TEXT); label.setTypeface(Typeface.create("sans-serif-condensed", Typeface.BOLD));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, -2, 1); lp.setMargins(icons != null ? dp(13) : 0, 0, dp(10), 0); row.addView(label, lp);
            row.addView(text("›", 24, ACCENT));
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, -2); p.setMargins(0, dp(compact ? 6 : 8), 0, 0); body.addView(row, p);
            row.setOnClickListener(v -> { if (!isShowing()) return; if (!keepOpen) dismiss(); listener.onClick(this, index); });
        }
    }
    private void addSingleChoiceItems(CharSequence[] items, int[] icons, int checked, DialogInterface.OnClickListener listener, boolean keepOpen) {
        android.widget.RadioGroup group = new android.widget.RadioGroup(context);
        group.setOrientation(LinearLayout.VERTICAL);
        for (int i = 0; i < items.length; i++) {
            final int index = i;
            android.widget.RadioButton radio = new android.widget.RadioButton(context);
            radio.setId(View.generateViewId()); radio.setText(items[i]);
            if (icons != null && i < icons.length && icons[i] != 0) {
                radio.setCompoundDrawablesRelativeWithIntrinsicBounds(0, 0, icons[i], 0);
                radio.setCompoundDrawablePadding(dp(12));
            }
            group.addView(radio, new android.widget.RadioGroup.LayoutParams(-1, -2));
            if (i == checked) group.check(radio.getId());
            radio.setOnClickListener(v -> { if (!isShowing()) return; if (!keepOpen) dismiss(); listener.onClick(this, index); });
        }
        addCustom(group);
    }
    static final class Builder {
        private final Context context;
        private CharSequence title, message, positive, negative, neutral;
        private DialogInterface.OnClickListener positiveAction, negativeAction, neutralAction, itemAction;
        private CharSequence[] items;
        private int[] itemIcons;
        private View custom;
        private boolean cancelable = true, compactItems, keepOpenOnItemSelection, singleChoice;
        private int checkedItem = -1;
        Builder(Context context) { this.context = context; }
        Builder setTitle(CharSequence v) { title = v; return this; }
        Builder setMessage(CharSequence v) { message = v; return this; }
        Builder setView(View v) { custom = v; return this; }
        Builder setCancelable(boolean v) { cancelable = v; return this; }
        Builder setCompactItems() { compactItems = true; return this; }
        Builder keepOpenOnItemSelection() { keepOpenOnItemSelection = true; return this; }
        Builder setItems(CharSequence[] v, DialogInterface.OnClickListener action) { return setItems(v, null, action); }
        Builder setItems(CharSequence[] v, int[] icons, DialogInterface.OnClickListener action) { items = v; itemIcons = icons; itemAction = action; return this; }
        Builder setSingleChoiceItems(CharSequence[] values, int checked, DialogInterface.OnClickListener action) { return setSingleChoiceItems(values, null, checked, action); }
        Builder setSingleChoiceItems(CharSequence[] values, int[] icons, int checked, DialogInterface.OnClickListener action) {
            items = values; itemIcons = icons; checkedItem = checked; itemAction = action; singleChoice = true; return this;
        }
        Builder setPositiveButton(CharSequence v, DialogInterface.OnClickListener action) { positive = v; positiveAction = action; return this; }
        Builder setNegativeButton(CharSequence v, DialogInterface.OnClickListener action) { negative = v; negativeAction = action; return this; }
        Builder setNeutralButton(CharSequence v, DialogInterface.OnClickListener action) { neutral = v; neutralAction = action; return this; }
        AppDialog create() {
            AppDialog d = new AppDialog(context); d.setTitle(title); d.setMessage(message); d.setCancelable(cancelable); d.setCanceledOnTouchOutside(cancelable);
            d.addCustom(custom); if (items != null) {
                if (singleChoice) d.addSingleChoiceItems(items, itemIcons, checkedItem, itemAction, keepOpenOnItemSelection);
                else d.addItems(items, itemIcons, itemAction, compactItems, keepOpenOnItemSelection);
            }
            d.addButton(BUTTON_POSITIVE, positive, positiveAction); d.addButton(BUTTON_NEUTRAL, neutral, neutralAction); d.addButton(BUTTON_NEGATIVE, negative, negativeAction);
            if (positive == null && negative == null && neutral == null) d.buttons.setVisibility(View.GONE);
            return d;
        }
        AppDialog show() { AppDialog d = create(); d.show(); return d; }
    }
}
