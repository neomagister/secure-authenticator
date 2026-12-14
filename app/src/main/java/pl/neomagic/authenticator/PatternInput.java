/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Rect;
import android.os.Bundle;
import android.view.MotionEvent;
import android.view.View;
import androidx.core.view.ViewCompat;
import androidx.core.view.accessibility.AccessibilityNodeInfoCompat;
import androidx.customview.widget.ExploreByTouchHelper;
import java.util.ArrayList;
import java.util.List;

/** Nine-point pattern entry; accessibility services can select the points individually. */
final class PatternInput extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final List<Integer> points = new ArrayList<>();
    private final ExploreByTouchHelper accessibility;
    private Runnable onChange = () -> {};
    private float dragX, dragY;
    private boolean dragging;
    PatternInput(Context context) {
        super(context); setFocusable(true); setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_YES);
        setContentDescription(context.getString(R.string.pattern_accessibility));
        accessibility = new ExploreByTouchHelper(this) {
            @Override protected int getVirtualViewAt(float x, float y) { int point = hit(x, y); return point < 0 ? INVALID_ID : point; }
            @Override protected void getVisibleVirtualViews(List<Integer> ids) { for (int i=0;i<9;i++) ids.add(i); }
            @Override protected void onPopulateNodeForVirtualView(int id, AccessibilityNodeInfoCompat node) {
                int size = Math.round(step() * .38f), x = Math.round(x(id)), y = Math.round(y(id));
                node.setContentDescription(getContext().getString(R.string.pattern_point, id + 1));
                node.setBoundsInParent(new Rect(x-size,y-size,x+size,y+size));
                node.setClickable(true); node.setSelected(points.contains(id)); node.addAction(AccessibilityNodeInfoCompat.ACTION_CLICK);
            }
            @Override protected boolean onPerformActionForVirtualView(int id, int action, Bundle args) {
                if (action != AccessibilityNodeInfoCompat.ACTION_CLICK) return false;
                select(id); sendEventForVirtualView(id, android.view.accessibility.AccessibilityEvent.TYPE_VIEW_CLICKED); return true;
            }
        };
        ViewCompat.setAccessibilityDelegate(this, accessibility);
    }
    void setOnChange(Runnable listener) { onChange=listener; }
    int size() { return points.size(); }
    char[] value() { char[] result = new char[points.size()]; for(int i=0;i<points.size();i++) result[i]=(char)('1'+points.get(i)); return result; }
    void clear() { points.clear(); dragging=false; invalidate(); accessibility.invalidateRoot(); onChange.run(); }
    private float step() { return Math.min(getWidth(),getHeight()) / 4f; }
    private float x(int i) { return getWidth()/2f + (i%3-1)*step(); }
    private float y(int i) { return getHeight()/2f + (i/3-1)*step(); }
    private int hit(float x,float y) { for(int i=0;i<9;i++) if(Math.hypot(x-x(i),y-y(i)) <= step()*.38f) return i; return -1; }
    private void select(int next) {
        if(next<0 || points.contains(next)) return;
        if(!points.isEmpty()) {
            int prev=points.get(points.size()-1), dx=next%3-prev%3, dy=next/3-prev/3;
            if ((dx==0 && Math.abs(dy)==2) || (dy==0 && Math.abs(dx)==2) || (Math.abs(dx)==2 && Math.abs(dy)==2)) {
                int middle=(prev/3+dy/2)*3+(prev%3+dx/2); if(!points.contains(middle)) points.add(middle);
            }
        }
        points.add(next); invalidate(); accessibility.invalidateRoot(); onChange.run();
    }
    @Override protected void onDraw(Canvas canvas) {
        super.onDraw(canvas); paint.setStrokeWidth(Math.max(3f,getResources().getDisplayMetrics().density*2)); paint.setColor(AppAppearance.color(getContext(), 0xFF95BEDA));
        for(int i=1;i<points.size();i++) canvas.drawLine(x(points.get(i-1)),y(points.get(i-1)),x(points.get(i)),y(points.get(i)),paint);
        if(dragging && !points.isEmpty()) { int last=points.get(points.size()-1); canvas.drawLine(x(last),y(last),dragX,dragY,paint); }
        for(int i=0;i<9;i++) { boolean selected=points.contains(i); paint.setStyle(Paint.Style.FILL); paint.setColor(selected?AppAppearance.color(getContext(), 0xFFB8D6E6):AppAppearance.color(getContext(), 0xFF273C48)); canvas.drawCircle(x(i),y(i),step()*.15f,paint); paint.setStyle(Paint.Style.STROKE); paint.setColor(selected?AppAppearance.color(getContext(), 0xFFE1F1F7):AppAppearance.color(getContext(), 0xFF7897A8)); canvas.drawCircle(x(i),y(i),step()*.15f,paint); paint.setStyle(Paint.Style.FILL); }
    }
    @Override public boolean onTouchEvent(MotionEvent e) {
        switch(e.getActionMasked()) {
            case MotionEvent.ACTION_DOWN: clear(); dragging=true; dragX=e.getX(); dragY=e.getY(); select(hit(dragX,dragY)); return true;
            case MotionEvent.ACTION_MOVE: dragX=e.getX(); dragY=e.getY(); select(hit(dragX,dragY)); invalidate(); return true;
            case MotionEvent.ACTION_UP: dragX=e.getX(); dragY=e.getY(); select(hit(dragX,dragY)); dragging=false; invalidate(); performClick(); return true;
            case MotionEvent.ACTION_CANCEL: clear(); return true;
            default: return super.onTouchEvent(e);
        }
    }
    @Override public boolean performClick() { super.performClick(); return true; }
    @Override protected boolean dispatchHoverEvent(MotionEvent event) { return accessibility.dispatchHoverEvent(event) || super.dispatchHoverEvent(event); }
}
