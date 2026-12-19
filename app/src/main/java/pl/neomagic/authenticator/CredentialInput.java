/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.Context;
import android.text.InputType;
import android.text.TextWatcher;
import android.text.Editable;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

final class CredentialInput extends LinearLayout {
    private final EditText textInput;
    private final PatternInput pattern;
    private final TextView error;
    CredentialInput(Context context, String type, String hint) {
        super(context); setOrientation(VERTICAL);
        if ("pattern".equals(type)) {
            TextView label = new TextView(context); label.setText(hint); label.setTextSize(14); label.setTextColor(AppAppearance.color(context, 0xFFB0C4D2)); addView(label);
            textInput=null; pattern=new PatternInput(context);
            int height=(int)(320*getResources().getDisplayMetrics().density+.5f); addView(pattern,new LayoutParams(-1,height));
            Button clear=new Button(context); clear.setText(R.string.pattern_clear); clear.setAllCaps(false); clear.setOnClickListener(v->pattern.clear()); addView(clear,new LayoutParams(-1,(int)(44*getResources().getDisplayMetrics().density+.5f)));
        } else {
            pattern=null; textInput=new EditText(context); textInput.setSingleLine(true); textInput.setHint(hint);
            textInput.setInputType("pin".equals(type) ? InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD : InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            if ("pin".equals(type)) textInput.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(14)});
            addView(textInput);
        }
        error=new TextView(context); error.setTextColor(0xFFFFB8C4); error.setTextSize(13); error.setGravity(Gravity.START); error.setVisibility(GONE); addView(error);
        if(pattern!=null) pattern.setOnChange(()->error.setVisibility(GONE));
        if(textInput!=null) textInput.addTextChangedListener(new TextWatcher() { public void beforeTextChanged(CharSequence s,int st,int c,int a) {} public void onTextChanged(CharSequence s,int st,int before,int count) { error.setVisibility(GONE); } public void afterTextChanged(Editable e) {} });
    }
    static char[] read(EditText input) {
        char[] result = new char[input.length()];
        input.getText().getChars(0, result.length, result, 0);
        return result;
    }
    char[] value() { return pattern != null ? pattern.value() : read(textInput); }
    void clear() {
        if (pattern != null) pattern.clear();
        else textInput.getText().clear();
    }
    void setError(String message) { error.setText(message); error.setVisibility(VISIBLE); error.announceForAccessibility(message); }
}
