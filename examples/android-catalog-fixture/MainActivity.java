package org.workflow.catalogfixture;
import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.widget.*;
import org.json.*;
import java.util.Locale;

/** Controlled read-only catalog. No network or account permissions. */
public final class MainActivity extends Activity {
  @Override public void onCreate(Bundle state) {
    super.onCreate(state);
    LinearLayout page = new LinearLayout(this); page.setOrientation(LinearLayout.VERTICAL); page.setPadding(16,24,16,12);
    TextView title = new TextView(this); title.setText("Workflow catalog"); title.setTextSize(22); page.addView(title);
    EditText input = new EditText(this); input.setContentDescription("Catalog query"); input.setSingleLine(true);
    input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS); page.addView(input);
    TextView result = new TextView(this); result.setContentDescription("Catalog result"); result.setText("Ready"); result.setTextSize(14);
    Button reset = new Button(this); reset.setText("Reset query"); reset.setContentDescription("Reset query");
    reset.setOnClickListener(v -> {input.setText(""); result.setText("Ready"); input.requestFocus();}); page.addView(reset);
    Button submit = new Button(this); submit.setText("Search catalog"); submit.setContentDescription("Search catalog");
    submit.setOnClickListener(v -> {
      String query = input.getText().toString();
      String[] names = {"Green tea","Black tea","Coffee beans","Ceramic mug"}; int[] stock = {8,3,5,2};
      try {
        JSONArray items = new JSONArray(); int total = 0;
        for(int i=0;i<names.length;i++) if(names[i].toLowerCase(Locale.ROOT).contains(query.toLowerCase(Locale.ROOT))) {
          items.put(new JSONObject().put("name",names[i]).put("stock",stock[i])); total+=stock[i];
        }
        result.setText(new JSONObject().put("query",query).put("items",items).put("total_stock",total).toString());
      } catch(JSONException error) {result.setText("Result unavailable");}
    }); page.addView(submit); page.addView(result); setContentView(page); input.requestFocus();
  }
}
