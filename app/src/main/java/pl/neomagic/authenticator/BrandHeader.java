/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.Context;
import android.graphics.Typeface;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Shared logo and name used in the main screen and application dialogs. */
final class BrandHeader {
    private BrandHeader() { }

    static LinearLayout create(Context context) {
        float density = context.getResources().getDisplayMetrics().density;
        int iconSize = (int) (46 * density + .5f);
        int gap = (int) (4 * density + .5f);
        LinearLayout header = new LinearLayout(context);
        header.setGravity(Gravity.CENTER_VERTICAL);
        ImageView icon = new ImageView(context);
        icon.setImageResource(AppAppearance.hud(context) ? R.drawable.ic_app_hud : R.drawable.ic_app);
        icon.setContentDescription(null);
        header.addView(icon, new LinearLayout.LayoutParams(iconSize, iconSize));
        TextView name = new TextView(context);
        name.setText(R.string.app_name);
        name.setTextColor(AppAppearance.color(context, 0xFFE1EBF4));
        name.setTypeface(Typeface.create("sans-serif-condensed", Typeface.BOLD));
        name.setLetterSpacing(.045f);
        name.setTextSize(18);
        name.setPadding(gap, 0, 0, 0);
        name.setSingleLine(true);
        name.setEllipsize(TextUtils.TruncateAt.END);
        name.setAutoSizeTextTypeUniformWithConfiguration(13, 18, 1, TypedValue.COMPLEX_UNIT_SP);
        header.addView(name, new LinearLayout.LayoutParams(0, -2, 1));
        return header;
    }
}
