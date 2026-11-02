package org.workflow.inputfixture;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.view.KeyEvent;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Local verification app. No network, credentials or device administration. */
public final class MainActivity extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(24, 32, 24, 12);
        TextView title = new TextView(this);
        title.setText("Workflow input fixture");
        title.setTextSize(22);
        page.addView(title);
        EditText input = new EditText(this);
        input.setId(1001);
        input.setContentDescription("Fixture input");
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setImeOptions(EditorInfo.IME_ACTION_DONE);
        page.addView(input);
        TextView result = new TextView(this);
        result.setId(1002);
        result.setText("Ready");
        result.setContentDescription("Echo result");
        result.setTextSize(18);
        Button echo = new Button(this);
        echo.setText("Echo input");
        echo.setOnClickListener(v -> result.setText("Value: " + input.getText().toString()));
        page.addView(echo);
        Button clear = new Button(this);
        clear.setText("Clear input");
        clear.setOnClickListener(v -> { input.setText(""); result.setText("Ready"); input.requestFocus(); });
        page.addView(clear);
        input.setOnEditorActionListener((v, action, event) -> {
            if (action == EditorInfo.IME_ACTION_DONE || (event != null && event.getKeyCode() == KeyEvent.KEYCODE_ENTER)) {
                result.setText("Value: " + input.getText().toString());
                return true;
            }
            return false;
        });
        page.addView(result);
        ScrollView scroll = new ScrollView(this);
        scroll.setId(1003);
        scroll.setContentDescription("Fixture rows");
        LinearLayout rows = new LinearLayout(this);
        rows.setOrientation(LinearLayout.VERTICAL);
        for (int i = 1; i <= 30; i++) {
            TextView row = new TextView(this);
            row.setText(String.format(java.util.Locale.ROOT, "Row %02d", i));
            row.setTextSize(18);
            row.setPadding(16, 28, 16, 28);
            rows.addView(row);
        }
        scroll.addView(rows);
        page.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(page);
        input.requestFocus();
    }
}
