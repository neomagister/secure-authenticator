/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.ClipData;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.DragEvent;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import org.json.JSONObject;

/** Handles local drag gestures without changing the stored list until the drop succeeds. */
final class AccountReorderController {
    interface MoveListener { void move(int from, int to, JSONObject account); }
    private final MainActivity activity;
    private final LinearLayout list;
    private final ScrollView scroll;
    private final MoveListener listener;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private DragSession session;
    private float viewportY;
    private int scrollDirection;
    private final Runnable autoScroll = new Runnable() {
        @Override public void run() {
            if (session == null || scrollDirection == 0) return;
            int previous = scroll.getScrollY();
            scroll.scrollBy(0, scrollDirection * dp(12));
            updateTarget(scroll.getScrollY() + viewportY);
            if (scroll.getScrollY() != previous) handler.postDelayed(this, 32);
        }
    };
    private static final class DragSession {
        final int from;
        final JSONObject account;
        final View card;
        int target;
        boolean dropped;
        View placeholder;
        LinearLayout.LayoutParams cardLayout;
        DragSession(int from, JSONObject account, View card) {
            this.from = from; this.account = account; this.card = card; this.target = from;
        }
    }
    AccountReorderController(MainActivity activity, LinearLayout list, ScrollView scroll, MoveListener listener) {
        this.activity = activity; this.list = list; this.scroll = scroll; this.listener = listener;
        list.setOnDragListener(this::onDrag);
    }
    void bind(View handle, View card, int index, JSONObject account, int count) {
        handle.setOnLongClickListener(view -> {
            DragSession drag = new DragSession(index, account, card);
            boolean started = view.startDragAndDrop(ClipData.newPlainText("", ""), new View.DragShadowBuilder(card), drag, 0);
            if (started) view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
            return started;
        });
        handle.setAccessibilityDelegate(new View.AccessibilityDelegate() {
            @Override public void onInitializeAccessibilityNodeInfo(View view, AccessibilityNodeInfo info) {
                super.onInitializeAccessibilityNodeInfo(view, info);
                if (index > 0) info.addAction(new AccessibilityNodeInfo.AccessibilityAction(R.id.action_move_account_up, activity.getString(R.string.move_account_up)));
                if (index + 1 < count) info.addAction(new AccessibilityNodeInfo.AccessibilityAction(R.id.action_move_account_down, activity.getString(R.string.move_account_down)));
            }
            @Override public boolean performAccessibilityAction(View view, int action, Bundle args) {
                if (action == R.id.action_move_account_up && index > 0) { listener.move(index, index - 1, account); return true; }
                if (action == R.id.action_move_account_down && index + 1 < count) { listener.move(index, index + 1, account); return true; }
                return super.performAccessibilityAction(view, action, args);
            }
        });
    }
    private boolean onDrag(View view, DragEvent event) {
        if (!(event.getLocalState() instanceof DragSession)) return false;
        DragSession drag = (DragSession) event.getLocalState();
        switch (event.getAction()) {
            case DragEvent.ACTION_DRAG_STARTED:
                session = drag;
                drag.cardLayout = (LinearLayout.LayoutParams) drag.card.getLayoutParams();
                drag.placeholder = new View(activity);
                GradientDrawable slot = new GradientDrawable();
                slot.setColor(AppAppearance.hud(activity) ? 0x553E100D : 0x55344855);
                slot.setCornerRadius(dp(22));
                slot.setStroke(dp(2), AppAppearance.color(activity, 0xFF9CC3FF), dp(7), dp(5));
                drag.placeholder.setBackground(slot);
                LinearLayout.LayoutParams slotLayout = new LinearLayout.LayoutParams(drag.cardLayout);
                slotLayout.height = drag.card.getHeight();
                list.removeView(drag.card); list.addView(drag.placeholder, drag.from, slotLayout);
                return true;
            case DragEvent.ACTION_DRAG_ENTERED: return true;
            case DragEvent.ACTION_DRAG_LOCATION:
                viewportY = event.getY() - scroll.getScrollY();
                updateTarget(event.getY()); updateAutoScroll(); return true;
            case DragEvent.ACTION_DRAG_EXITED:
                stopAutoScroll(); return true;
            case DragEvent.ACTION_DROP:
                updateTarget(event.getY()); drag.dropped = true; stopAutoScroll(); return true;
            case DragEvent.ACTION_DRAG_ENDED:
                stopAutoScroll(); list.removeView(drag.placeholder); list.addView(drag.card, drag.from, drag.cardLayout); session = null;
                if (drag.dropped && event.getResult() && drag.from != drag.target) listener.move(drag.from, drag.target, drag.account);
                return true;
            default: return true;
        }
    }
    private void updateTarget(float y) {
        if (session == null || session.placeholder == null) return;
        int target = 0;
        for (int i = 0; i < list.getChildCount(); i++) {
            View child = list.getChildAt(i);
            if (child == session.placeholder) continue;
            if (y < (child.getTop() + child.getBottom()) / 2f) break;
            target++;
        }
        if (target == session.target) return;
        session.target = target;
        View placeholder = session.placeholder;
        LinearLayout.LayoutParams params = (LinearLayout.LayoutParams) placeholder.getLayoutParams();
        list.removeView(placeholder);
        list.addView(placeholder, target, params);
    }
    private void updateAutoScroll() {
        int edge = dp(64);
        int direction = viewportY < edge ? -1 : viewportY > scroll.getHeight() - edge ? 1 : 0;
        if (direction == scrollDirection) return;
        stopAutoScroll(); scrollDirection = direction;
        if (direction != 0) handler.post(autoScroll);
    }
    private void stopAutoScroll() { scrollDirection = 0; handler.removeCallbacks(autoScroll); }
    private int dp(float value) { return (int) (value * activity.getResources().getDisplayMetrics().density + .5f); }
}
