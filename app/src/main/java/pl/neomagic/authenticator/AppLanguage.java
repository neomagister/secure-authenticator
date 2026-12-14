/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.Context;
import android.content.res.Configuration;
import android.content.res.Resources;
import android.os.LocaleList;
import java.util.Locale;

/** Stores the user's language preference separately from the encrypted vault. */
final class AppLanguage {
    static final String SYSTEM = "system", POLISH = "pl", ENGLISH = "en";
    private static final String SETTINGS = "settings", KEY = "language";
    private AppLanguage() { }

    static String preference(Context context) {
        return context.getSharedPreferences(SETTINGS, Context.MODE_PRIVATE).getString(KEY, SYSTEM);
    }
    static void save(Context context, String language) {
        context.getSharedPreferences(SETTINGS, Context.MODE_PRIVATE).edit().putString(KEY, language).apply();
    }
    private static Locale selectedLocale(Context context) {
        LocaleList locales = Resources.getSystem().getConfiguration().getLocales();
        Locale system = locales.isEmpty() ? Locale.getDefault() : locales.get(0);
        return resolve(preference(context), system);
    }
    static Locale resolve(String choice, Locale system) {
        if (SYSTEM.equals(choice)) choice = POLISH.equalsIgnoreCase(system.getLanguage()) ? POLISH : ENGLISH;
        return Locale.forLanguageTag(POLISH.equals(choice) ? POLISH : ENGLISH);
    }
    static Context wrap(Context context) {
        Configuration config = new Configuration(context.getResources().getConfiguration());
        config.setLocale(selectedLocale(context));
        return context.createConfigurationContext(config);
    }
    @SuppressWarnings("deprecation")
    static void apply(Context context) {
        Resources resources = context.getResources();
        Configuration config = new Configuration(resources.getConfiguration());
        config.setLocale(selectedLocale(context));
        resources.updateConfiguration(config, resources.getDisplayMetrics());
    }
}
