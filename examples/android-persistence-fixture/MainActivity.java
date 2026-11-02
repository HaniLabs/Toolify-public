package org.workflow.persistencefixture;
import android.app.Activity;
import android.os.Bundle;
import android.content.SharedPreferences;
import android.text.InputType;
import android.widget.*;

/** Local persisted note, used only to verify isolated emulator app data. */
public final class MainActivity extends Activity {
 @Override public void onCreate(Bundle state) {
  super.onCreate(state);
  SharedPreferences prefs=getSharedPreferences("notes",MODE_PRIVATE);
  LinearLayout page=new LinearLayout(this);page.setOrientation(LinearLayout.VERTICAL);page.setPadding(16,24,16,12);
  TextView title=new TextView(this);title.setText("Workflow persistence fixture");page.addView(title);
  TextView saved=new TextView(this);saved.setContentDescription("Persisted note");saved.setText(prefs.getString("note","No saved note"));page.addView(saved);
  EditText input=new EditText(this);input.setContentDescription("New local note");input.setSingleLine(true);input.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);page.addView(input);
  Button save=new Button(this);save.setText("Save local note");save.setContentDescription("Save local note");
  save.setOnClickListener(v->{String text=input.getText().toString();if(prefs.edit().putString("note",text).commit())saved.setText(text);});page.addView(save);
  setContentView(page);input.requestFocus();
 }
}
