/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.RectF;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.LinearGradient;
import android.graphics.Shader;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.graphics.drawable.Drawable;

/** User-selected local appearance; it never changes vault data. */
final class AppAppearance {
    static final String METAL = "metal", HUD = "hud";
    private AppAppearance() { }
    static String selected(Context context) {
        return context.getSharedPreferences("settings", Context.MODE_PRIVATE).getString("appearance", METAL);
    }
    static boolean hud(Context context) { return HUD.equals(selected(context)); }
    static void save(Context context, String value) {
        context.getSharedPreferences("settings", Context.MODE_PRIVATE).edit().putString("appearance", value).apply();
    }
    static int color(Context context, int original) {
        if (!hud(context)) return original;
        switch (original) {
            case 0xFFE1EBF4: return 0xFFF6E5E0;
            case 0xFF97ABBA: return 0xFFC6B6B4;
            case 0xFF95BEDA: case 0xFF9CC3FF: return 0xFFFF3038;
            case 0xFFB0C4D2: return 0xFFE2B8AD;
            case 0xFF1E2830: return 0xFF21100F;
            case 0xFF0A1016: return 0xFF080607;
            case 0xFF3E505B: return 0xFF8A3636;
            case 0xFF34434D: case 0xFF34434C: return 0xFF351513;
            case 0xFF1E2A33: case 0xFF1A252D: return 0xFF1B0C0C;
            case 0xFF172129: return 0xFF100909;
            case 0xFF536B79: case 0xFF465C6A: case 0xFF455B67: case 0xFF506774: return 0xFF79342E;
            case 0xFF26343E: case 0xFF344954: case 0xFF202E38: return 0xFF291210;
            case 0xFF111B22: return 0xFF100909;
            case 0xFF91A7B5: return 0xFFB88F88;
            case 0xFF122740: return 0xFF210807;
            case 0xFFB8D6E6: return 0xFFFF3338;
            case 0xFFD5E8F2: return 0xFFE66552;
            case 0xFF91B7CF: return 0xFFE83D30;
            case 0xFFB8D5E3: return 0xFFCB2A20;
            case 0xFF33424B: return 0xFF4A211C;
            case 0xFF293B5B: return 0xFF3A1714;
            case 0xFFA7C8F7: return 0xFFE02C20;
            case 0xFFD5E6FF: return 0xFFFFB19E;
            case 0xFF273C48: return 0xFF421C19;
            case 0xFF7897A8: return 0xFFC26253;
            case 0xFFE1F1F7: return 0xFFFFD4C5;
            default: return original;
        }
    }
    static Drawable tacticalBackground(Context context) { return new TacticalBackground(context.getResources().getDisplayMetrics().density, hud(context)); }
    static Drawable tacticalPanel(Context context, boolean primary, boolean decorative) {
        return new TacticalPanel(context.getResources().getDisplayMetrics().density, primary, decorative, hud(context));
    }
    static Drawable tacticalProgress(Context context) {
        return new TacticalProgress(context.getResources().getDisplayMetrics().density, hud(context));
    }
    /** Reuses the supplied artwork's armor strips without scaling the end fittings. */
    static Drawable accountStrip(Context context, boolean header) {
        return new AccountStrip(context, header);
    }
    private static final class AccountStrip extends Drawable {
        private static Bitmap artwork;
        private final Bitmap image;
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG | Paint.FILTER_BITMAP_FLAG);
        private final boolean header;
        AccountStrip(Context context, boolean header) {
            synchronized (AccountStrip.class) {
                if (artwork == null) artwork = BitmapFactory.decodeResource(context.getResources(), R.drawable.tactical_reference);
                image = artwork;
            }
            this.header = header;
        }
        @Override public void draw(Canvas canvas) {
            if (image == null) return;
            Rect b = getBounds(); float h = b.height(), left = b.left, right = b.right;
            if (header) {
                // The original header rail, retaining its end fittings and illuminated stripes.
                canvas.drawBitmap(image, new Rect(253, 140, 1205, 193), new RectF(left,b.top,right,b.bottom), paint);
                // An inset nameplate covers the original caption and gives account names room.
                float plateLeft = left + b.width() * .075f, plateRight = left + b.width() * .84f;
                paint.setShader(new LinearGradient(0,b.top,0,b.bottom,
                    new int[]{0xFF26191A,0xF5100809,0xFF21090A}, null, Shader.TileMode.CLAMP));
                canvas.drawRoundRect(plateLeft,b.top+h*.13f,plateRight,b.bottom-h*.13f,h*.06f,h*.06f,paint);
                paint.setShader(null); paint.setColor(0xFFD52B31); paint.setStyle(Paint.Style.STROKE);
                paint.setStrokeWidth(Math.max(1f,h*.025f));
                canvas.drawRoundRect(plateLeft,b.top+h*.13f,plateRight,b.bottom-h*.13f,h*.06f,h*.06f,paint);
                paint.setStyle(Paint.Style.FILL); paint.setColor(0xFFFFFFFF);
            } else {
                canvas.drawBitmap(image, new Rect(263, 439, 1201, 470), new RectF(left,b.top,right,b.bottom), paint);
            }
        }
        @Override public void setAlpha(int alpha) { paint.setAlpha(alpha); invalidateSelf(); }
        @Override public void setColorFilter(ColorFilter filter) { paint.setColorFilter(filter); invalidateSelf(); }
        @SuppressWarnings("deprecation") @Override public int getOpacity() { return PixelFormat.TRANSLUCENT; }
    }
    static Drawable accountBody(Context context) {
        return new AccountBody(context.getResources().getDisplayMetrics().density);
    }
    private static final class AccountBody extends Drawable {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final float density;
        AccountBody(float density) { this.density = density; }
        @Override public void draw(Canvas canvas) {
            Rect b = getBounds(); float d = density;
            paint.setShader(new LinearGradient(0,b.top,0,b.bottom,
                new int[]{0xFF201113,0xFF0B0809,0xFF130809},null,Shader.TileMode.CLAMP));
            canvas.drawRect(b,paint); paint.setShader(null);
            paint.setColor(0x1AFF2833); paint.setStrokeWidth(.5f*d);
            for (float x=b.left+18*d; x<b.right; x+=18*d) canvas.drawLine(x,b.top,x,b.bottom,paint);
            for (float y=b.top+18*d; y<b.bottom; y+=18*d) canvas.drawLine(b.left,y,b.right,y,paint);
            paint.setColor(0xFFB91D25);paint.setStrokeWidth(1*d);
            float right=b.right-12*d, top=b.top+9*d;
            canvas.drawLine(right-16*d,top,right,top,paint); canvas.drawLine(right,top,right,top+8*d,paint);
        }
        @Override public void setAlpha(int alpha) { paint.setAlpha(alpha); invalidateSelf(); }
        @Override public void setColorFilter(ColorFilter filter) { paint.setColorFilter(filter); invalidateSelf(); }
        @SuppressWarnings("deprecation") @Override public int getOpacity() { return PixelFormat.OPAQUE; }
    }
    static Drawable sectionDivider(Context context) {
        return new SectionDivider(context.getResources().getDisplayMetrics().density, hud(context));
    }
    private static final class SectionDivider extends Drawable {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path stripe = new Path();
        private final float density;
        private final boolean red;
        SectionDivider(float density, boolean red) { this.density=density; this.red=red; }
        @Override public void draw(Canvas canvas) {
            Rect b=getBounds(); float d=density, center=b.centerY(), left=b.left+4*d, right=b.right-4*d;
            paint.setStyle(Paint.Style.STROKE);paint.setStrokeWidth(d);
            paint.setColor(red ? 0xFF604849 : 0xFF526D7E);canvas.drawLine(left,center-1.5f*d,right,center-1.5f*d,paint);
            paint.setColor(red ? 0xFF9B1C24 : 0xFF176B9D);canvas.drawLine(left,center+1.5f*d,right,center+1.5f*d,paint);
            paint.setStyle(Paint.Style.FILL);paint.setColor(red ? 0xFFEF2530 : 0xFF40BFFF);
            for(int i=0;i<3;i++) {
                float x=right-(28-i*8)*d;
                stripe.reset();stripe.moveTo(x,center+2*d);stripe.lineTo(x+4*d,center+2*d);
                stripe.lineTo(x+7*d,center-2*d);stripe.lineTo(x+3*d,center-2*d);stripe.close();canvas.drawPath(stripe,paint);
            }
        }
        @Override public void setAlpha(int alpha) { paint.setAlpha(alpha); invalidateSelf(); }
        @Override public void setColorFilter(ColorFilter filter) { paint.setColorFilter(filter); invalidateSelf(); }
        @SuppressWarnings("deprecation") @Override public int getOpacity() { return PixelFormat.TRANSLUCENT; }
    }
    private static final class TacticalPanel extends Drawable {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path path = new Path();
        private final float density;
        private final boolean primary, decorative, red;
        TacticalPanel(float density, boolean primary, boolean decorative, boolean red) {
            this.density = density; this.primary = primary; this.decorative = decorative; this.red = red;
        }
        @Override public void draw(Canvas canvas) {
            Rect b = getBounds(); float d = density, l=b.left+1*d, t=b.top+1*d, r=b.right-1*d, bottom=b.bottom-1*d;
            float cut=Math.min(12*d, Math.min((r-l)/5f, (bottom-t)/4f));
            path.reset(); path.moveTo(l+cut,t); path.lineTo(r-cut,t); path.lineTo(r,t+cut); path.lineTo(r,bottom-cut);
            path.lineTo(r-cut,bottom); path.lineTo(l+cut,bottom); path.lineTo(l,bottom-cut); path.lineTo(l,t+cut); path.close();
            paint.setStyle(Paint.Style.FILL);
            paint.setShader(new LinearGradient(0,t,0,bottom,primary ? (red ? new int[]{0xFFFF3038,0xFF99000C,0xFF350008} : new int[]{0xFF0877AC,0xFF074778,0xFF051E3B}) : (red ? new int[]{0xFF383232,0xFF100D0E,0xFF060606} : new int[]{0xFF303C46,0xFF10191F,0xFF05090D}),null,Shader.TileMode.CLAMP));
            canvas.drawPath(path,paint); paint.setShader(null);
            paint.setStyle(Paint.Style.STROKE); paint.setStrokeWidth(d); paint.setColor(primary ? (red ? 0xFFFF6064 : 0xFF66CFFF) : (red ? 0xFF8D7775 : 0xFF7893A5)); canvas.drawPath(path,paint);
            paint.setColor(primary ? (red ? 0xFFFF7778 : 0xFF8ADFFF) : (red ? 0xFF821C21 : 0xFF176B9D)); paint.setStrokeWidth(d);
            canvas.drawLine(l+cut,t+4*d,r-cut,t+4*d,paint);
            canvas.drawLine(l+cut,bottom-4*d,r-cut,bottom-4*d,paint);
            if (decorative && r-l>130*d && bottom-t>60*d) {
                paint.setStyle(Paint.Style.FILL); paint.setColor(red ? 0xFFEF2530 : 0xFF40BFFF);
                float x=r-46*d, y=bottom-9*d;
                for(int i=0;i<3;i++){ path.reset();path.moveTo(x+i*9*d,y);path.lineTo(x+5*d+i*9*d,y);path.lineTo(x+9*d+i*9*d,y-5*d);path.lineTo(x+4*d+i*9*d,y-5*d);path.close();canvas.drawPath(path,paint); }
                paint.setColor(red ? 0xFF897C7B : 0xFF91A9B6); canvas.drawCircle(l+8*d,t+8*d,1.3f*d,paint); canvas.drawCircle(r-8*d,t+8*d,1.3f*d,paint);
            }
            paint.setStyle(Paint.Style.FILL);
        }
        @Override public void setAlpha(int alpha) { paint.setAlpha(alpha); invalidateSelf(); }
        @Override public void setColorFilter(ColorFilter filter) { paint.setColorFilter(filter); invalidateSelf(); }
        @SuppressWarnings("deprecation") @Override public int getOpacity() { return PixelFormat.TRANSLUCENT; }
    }
    private static final class TacticalProgress extends Drawable {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path segment = new Path();
        private final float density;
        private final boolean red;
        TacticalProgress(float density, boolean red) { this.density=density; this.red=red; }
        @Override protected boolean onLevelChange(int level) { invalidateSelf(); return true; }
        @Override public void draw(Canvas canvas) {
            Rect b=getBounds(); int count=Math.max(1,(int)(b.width()/(12*density))); float width=b.width()/(float)count;
            for(int i=0;i<count;i++) {
                float x=b.left+i*width, gap=2*density, skew=Math.min(3*density,width/4);
                segment.reset(); segment.moveTo(x+skew,b.top); segment.lineTo(x+width-gap,b.top);
                segment.lineTo(x+width-gap-skew,b.bottom); segment.lineTo(x,b.bottom); segment.close();
                paint.setColor((i+1)*10000<=getLevel()*count ? (red ? 0xFFFF2833 : 0xFF45C5FF) : (red ? 0xFF3B3030 : 0xFF303D48)); canvas.drawPath(segment,paint);
            }
        }
        @Override public void setAlpha(int alpha) { paint.setAlpha(alpha); invalidateSelf(); }
        @Override public void setColorFilter(ColorFilter filter) { paint.setColorFilter(filter); invalidateSelf(); }
        @SuppressWarnings("deprecation") @Override public int getOpacity() { return PixelFormat.TRANSLUCENT; }
    }
    private static final class TacticalBackground extends Drawable {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final float density;
        private final boolean red;
        TacticalBackground(float density, boolean red) { this.density = density; this.red = red; }
        @Override public void draw(Canvas canvas) {
            Rect b = getBounds(); canvas.drawColor(red ? 0xFF080607 : 0xFF050A0F);
            paint.setShader(new LinearGradient(0,b.top,0,b.bottom, red ? new int[]{0xFF1E1415,0xFF090708,0xFF120607} : new int[]{0xFF15212A,0xFF070C11,0xFF06121B}, null, Shader.TileMode.CLAMP)); canvas.drawRect(b,paint); paint.setShader(null);
            paint.setStrokeWidth(density); paint.setColor(red ? 0x2F912027 : 0x2F248CC0);
            for (float y = b.top + 8*density; y < b.bottom; y += 8*density) canvas.drawLine(b.left, y, b.right, y, paint);
            paint.setColor(red ? 0xFFAB2029 : 0xFF2388BE); paint.setStrokeWidth(2*density);
            float m=10*density, length=34*density, top=b.top+18*density, bottom=b.bottom-18*density;
            canvas.drawLine(b.left+m,top,b.left+m+length,top,paint); canvas.drawLine(b.left+m,top,b.left+m,top+length,paint);
            canvas.drawLine(b.right-m-length,top,b.right-m,top,paint); canvas.drawLine(b.right-m,top,b.right-m,top+length,paint);
            canvas.drawLine(b.left+m,bottom,b.left+m+length,bottom,paint); canvas.drawLine(b.right-m-length,bottom,b.right-m,bottom,paint);
        }
        @Override public void setAlpha(int alpha) { }
        @Override public void setColorFilter(ColorFilter filter) { }
        @SuppressWarnings("deprecation") @Override public int getOpacity() { return PixelFormat.OPAQUE; }
    }
}
