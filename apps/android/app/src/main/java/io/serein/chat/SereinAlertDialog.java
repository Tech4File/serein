package io.serein.chat;

import android.app.Dialog;
import android.content.Context;
import android.content.DialogInterface;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.os.Build;

/** Branded, app-owned confirmation and alert surface; platform permission UI remains system-owned. */
final class SereinAlertDialog extends Dialog {
    static final int BUTTON_POSITIVE = -1;
    static final int BUTTON_NEGATIVE = -2;
    static final int BUTTON_NEUTRAL = -3;

    private final Builder spec;
    private final Button positiveButton;
    private final Button negativeButton;
    private final Button neutralButton;
    private boolean contentBuilt;

    private SereinAlertDialog(Context context, Builder spec) {
        super(context);
        this.spec = spec;
        setCancelable(spec.cancelable);
        if (spec.cancelListener != null) setOnCancelListener(spec.cancelListener);
        LinearLayout shell = SereinUi.column(context);
        shell.setPadding(SereinUi.dp(context, 20), SereinUi.dp(context, 18),
                SereinUi.dp(context, 20), SereinUi.dp(context, 16));
        shell.setBackground(SereinUi.shape(context, SereinUi.surface(context), SereinTokens.DIALOG_RADIUS_DP));
        shell.setFocusableInTouchMode(true);

        LinearLayout brand = SereinUi.row(context);
        TextView mark = SereinUi.text(context, "s", 16, SereinUi.WHITE, true);
        mark.setGravity(Gravity.CENTER);
        mark.setBackground(SereinUi.shape(context, SereinUi.accent(context), SereinTokens.BUTTON_RADIUS_DP));
        brand.addView(mark, new LinearLayout.LayoutParams(SereinUi.dp(context, 34), SereinUi.dp(context, 34)));
        TextView wordmark = SereinUi.label(context, "SEREIN · SECURE SPACE");
        wordmark.setTextColor(SereinUi.muted(context));
        LinearLayout.LayoutParams wordmarkLp = new LinearLayout.LayoutParams(-2, -2);
        wordmarkLp.leftMargin = SereinUi.dp(context, 10);
        brand.addView(wordmark, wordmarkLp);
        shell.addView(brand);

        if (spec.title != null && spec.title.length() > 0) {
            TextView title = SereinUi.text(context, spec.title.toString(), 18, SereinUi.text(context), true);
            title.setContentDescription(spec.title.toString());
            if (Build.VERSION.SDK_INT >= 28) title.setAccessibilityHeading(true);
            title.setPadding(0, SereinUi.dp(context, 16), 0, SereinUi.dp(context, 4));
            shell.addView(title);
        }
        if (spec.message != null && spec.message.length() > 0) {
            TextView message = SereinUi.text(context, spec.message.toString(), 13, SereinUi.muted(context), false);
            message.setLineSpacing(SereinUi.dp(context, 3), 1f);
            message.setTextIsSelectable(true);
            message.setPadding(0, SereinUi.dp(context, 6), 0, SereinUi.dp(context, 10));
            shell.addView(message);
        }
        if (spec.items != null) {
            LinearLayout items = SereinUi.column(context);
            items.setPadding(0, SereinUi.dp(context, 8), 0, SereinUi.dp(context, 4));
            for (int index = 0; index < spec.items.length; index++) {
                final int itemIndex = index;
                Button item = SereinUi.button(context, spec.items[index].toString(), false);
                item.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
                item.setContentDescription(spec.items[index].toString());
                items.addView(item, SereinUi.margin(context, -1, -2, 0, 4, 0, 4));
                item.setOnClickListener(view -> {
                    dismiss();
                    spec.itemListener.onClick(this, itemIndex);
                });
            }
            shell.addView(items);
        }
        if (spec.view != null) {
            FrameLayout customContent = new FrameLayout(context);
            customContent.setPadding(0, SereinUi.dp(context, 6), 0, SereinUi.dp(context, 8));
            if (spec.view.getParent() instanceof android.view.ViewGroup) {
                ((android.view.ViewGroup) spec.view.getParent()).removeView(spec.view);
            }
            customContent.addView(spec.view, new FrameLayout.LayoutParams(-1, -2));
            shell.addView(customContent, new LinearLayout.LayoutParams(-1, -2));
        }
        LinearLayout actions = SereinUi.column(context);
        actions.setGravity(Gravity.CENTER_HORIZONTAL);
        actions.setPadding(0, SereinUi.dp(context, 14), 0, 0);
        positiveButton = makeAction(context, spec.positive, true, BUTTON_POSITIVE);
        negativeButton = makeAction(context, spec.negative, false, BUTTON_NEGATIVE);
        neutralButton = makeAction(context, spec.neutral, false, BUTTON_NEUTRAL);
        addAction(actions, neutralButton, context);
        addAction(actions, negativeButton, context);
        addAction(actions, positiveButton, context);
        if (actions.getChildCount() > 0) shell.addView(actions);

        SereinBoundedScrollView scroller = new SereinBoundedScrollView(context);
        scroller.setFillViewport(true);
        scroller.setClipToPadding(false);
        scroller.setMaximumHeight((int) (context.getResources().getDisplayMetrics().heightPixels * 0.78f));
        scroller.addView(shell, new ScrollView.LayoutParams(-1, -2));
        setContentView(scroller);
        Window window = getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);
            WindowManager.LayoutParams attributes = window.getAttributes();
            attributes.dimAmount = 0.52f;
            attributes.gravity = Gravity.CENTER;
            window.setAttributes(attributes);
            window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        }
        contentBuilt = true;
    }

    private Button makeAction(Context context, Action action, boolean primary, int which) {
        if (action == null) return null;
        boolean destructive = action.title.toString().toLowerCase(java.util.Locale.ROOT).matches(".*(delete|remove|block|revoke|skip restore).*" );
        Button button = SereinUi.button(context, action.title.toString(), primary && !destructive);
        button.setTextColor(destructive ? (SereinUi.isDark(context) ? 0xFFFF9A9A : 0xFFA84347)
                : (primary ? SereinUi.accent(context) : SereinUi.muted(context)));
        button.setMinHeight(SereinUi.dp(context, SereinTokens.BUTTON_HEIGHT_DP));
        button.setOnClickListener(view -> {
            dismiss();
            if (action.listener != null) action.listener.onClick(this, which);
        });
        return button;
    }

    private static void addAction(LinearLayout column, Button button, Context context) {
        if (button == null) return;
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        if (column.getChildCount() > 0) params.topMargin = SereinUi.dp(context, 8);
        column.addView(button, params);
    }

    private static final class SereinBoundedScrollView extends ScrollView {
        private int maximumHeight;
        SereinBoundedScrollView(Context context) { super(context); }
        void setMaximumHeight(int value) { maximumHeight = Math.max(1, value); }
        @Override protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
            if (maximumHeight > 0) {
                heightMeasureSpec = MeasureSpec.makeMeasureSpec(maximumHeight, MeasureSpec.AT_MOST);
            }
            super.onMeasure(widthMeasureSpec, heightMeasureSpec);
        }
    }

    @Override public void show() {
        super.show();
        Window window = getWindow();
        if (window != null) {
            int available = getContext().getResources().getDisplayMetrics().widthPixels - SereinUi.dp(getContext(), 40);
            int max = SereinUi.dp(getContext(), SereinTokens.MODAL_MAX_WIDTH_DP);
            window.setLayout(Math.min(available, max), WindowManager.LayoutParams.WRAP_CONTENT);
        }
    }

    Button getButton(int which) {
        if (!contentBuilt) return null;
        switch (which) {
            case BUTTON_POSITIVE: return positiveButton;
            case BUTTON_NEGATIVE: return negativeButton;
            case BUTTON_NEUTRAL: return neutralButton;
            default: return null;
        }
    }

    void styleButtons(boolean destructive) {
        Context context = getContext();
        if (positiveButton != null) positiveButton.setTextColor(destructive
                ? (SereinUi.isDark(context) ? 0xFFFF9A9A : 0xFFA84347) : SereinUi.accent(context));
        if (negativeButton != null) negativeButton.setTextColor(SereinUi.muted(context));
    }

    static final class Builder {
        private final Context context;
        private CharSequence title;
        private CharSequence message;
        private View view;
        private CharSequence[] items;
        private Action positive;
        private Action negative;
        private Action neutral;
        private DialogInterface.OnClickListener itemListener;
        private DialogInterface.OnCancelListener cancelListener;
        private boolean cancelable = true;

        Builder(Context context) { this.context = context; }
        Builder setTitle(CharSequence value) { title = value; return this; }
        Builder setMessage(CharSequence value) { message = value; return this; }
        Builder setView(View value) { view = value; return this; }
        Builder setItems(CharSequence[] values, DialogInterface.OnClickListener listener) { items = values; itemListener = listener; return this; }
        Builder setPositiveButton(CharSequence label, DialogInterface.OnClickListener listener) { positive = new Action(label, listener); return this; }
        Builder setNegativeButton(CharSequence label, DialogInterface.OnClickListener listener) { negative = new Action(label, listener); return this; }
        Builder setNeutralButton(CharSequence label, DialogInterface.OnClickListener listener) { neutral = new Action(label, listener); return this; }
        Builder setCancelable(boolean value) { cancelable = value; return this; }
        Builder setOnCancelListener(DialogInterface.OnCancelListener listener) { cancelListener = listener; return this; }
        SereinAlertDialog create() { return new SereinAlertDialog(context, this); }
        SereinAlertDialog show() { SereinAlertDialog dialog = create(); dialog.show(); return dialog; }
    }

    private static final class Action {
        final CharSequence title;
        final DialogInterface.OnClickListener listener;
        Action(CharSequence title, DialogInterface.OnClickListener listener) { this.title = title; this.listener = listener; }
    }
}
